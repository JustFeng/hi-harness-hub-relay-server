import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { createServer as createHttpServer } from 'node:http';
import { createServer as createHttpsServer } from 'node:https';
import { readFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { WebSocketServer } from 'ws';

const MAX_BODY_BYTES = 1024 * 1024;
const RATE_WINDOW_MS = 60_000;
const rootDir = dirname(fileURLToPath(import.meta.url));

function tokenMatch(provided, expected) {
  if (!expected) return true;
  if (typeof provided !== 'string' || !provided) return false;
  const a = createHash('sha256').update(provided).digest();
  const b = createHash('sha256').update(expected).digest();
  return timingSafeEqual(a, b);
}

function extractToken(req, reqUrl) {
  const header = req.headers.authorization;
  if (typeof header === 'string' && header.startsWith('Bearer ')) {
    return header.slice('Bearer '.length).trim();
  }
  return reqUrl.searchParams.get('token') ?? '';
}

/**
 * Stateless Zero-Knowledge Hub Relay Server with 2-role credential isolation:
 * - hostToken  (required by default): authorizes Runtime Host outbound registration (/v1/relay/host).
 * - adminToken (required by default): authorizes Admin dashboard & management APIs (/api/stats, /api/hosts/:id/disconnect).
 * Client authentication is handled end-to-end by the Runtime Host (one-time QR pairCode + Ed25519 device keys).
 *
 * Tracks ONLY routing metadata (hostId, deviceId, counts, bytes, uptime).
 * NEVER stores or decrypts plaintext payloads, pairing codes, or Runtime tokens.
 */
export async function startHubRelayServer({
  host = '0.0.0.0',
  port = 8787,
  tls,
  hostToken,
  adminToken,
  relayToken, // Legacy alias for hostToken + adminToken
  allowOpenHost = false,
  allowOpenAdmin = false,
  maxRequestsPerMinute = 300,
  heartbeatMs = 20_000,
  onWireFrame,
} = {}) {
  const effectiveHostToken =
    hostToken || relayToken || (allowOpenHost ? '' : randomBytes(24).toString('base64url'));
  const effectiveAdminToken =
    adminToken || relayToken || (allowOpenAdmin ? '' : randomBytes(24).toString('base64url'));

  const startedAt = Date.now();
  const hostEntries = new Map(); // hostId -> { ws, ip, connectedAt, lastSeenAt, rpcCount, frameCount, bytesRelayed, devices: Map<deviceId, lastSeenAt> }
  const seenDevices = new Map(); // deviceId -> { hostId, firstSeenAt, lastSeenAt, rpcCount, onlineStreams }
  const pendingRpcs = new Map(); // reqId -> { resolve, reject, timer, hostId }
  const clientStreams = new Map(); // streamId -> { ws, hostId, deviceId, ip, openedAt }
  const rateBuckets = new Map(); // ip -> { count, resetAt }

  const totals = {
    rpcCount: 0,
    streamFrameCount: 0,
    bytesRelayed: 0,
    rateLimitedCount: 0,
    authRejectedCount: 0,
  };

  function clientIpFrom(req) {
    const fwd = req.headers['x-forwarded-for'];
    if (typeof fwd === 'string' && fwd.trim()) return fwd.split(',')[0].trim();
    return req.socket?.remoteAddress?.replace(/^::ffff:/, '') ?? '';
  }

  function allowRate(ip) {
    if (!ip || maxRequestsPerMinute <= 0) return true;
    const now = Date.now();
    const bucket = rateBuckets.get(ip);
    if (!bucket || bucket.resetAt <= now) {
      rateBuckets.set(ip, { count: 1, resetAt: now + RATE_WINDOW_MS });
      return true;
    }
    if (bucket.count >= maxRequestsPerMinute) {
      totals.rateLimitedCount++;
      return false;
    }
    bucket.count++;
    return true;
  }

  function checkRole(req, reqUrl, role) {
    const provided = extractToken(req, reqUrl);
    if (role === 'host') return tokenMatch(provided, effectiveHostToken);
    if (role === 'admin') return tokenMatch(provided, effectiveAdminToken);
    return false;
  }

  function touchDevice(deviceId, hostId, { rpc = false, streamDelta = 0 } = {}) {
    if (!deviceId || typeof deviceId !== 'string') return;
    const now = Date.now();
    const entry = seenDevices.get(deviceId) ?? {
      deviceId,
      hostId,
      firstSeenAt: now,
      lastSeenAt: now,
      rpcCount: 0,
      onlineStreams: 0,
    };
    entry.hostId = hostId;
    entry.lastSeenAt = now;
    if (rpc) entry.rpcCount++;
    entry.onlineStreams = Math.max(0, entry.onlineStreams + streamDelta);
    seenDevices.set(deviceId, entry);

    const h = hostEntries.get(hostId);
    if (h) h.devices.set(deviceId, now);
  }

  function statsSnapshot() {
    const now = Date.now();
    const hosts = [...hostEntries.entries()].map(([hostId, h]) => ({
      hostId,
      ip: h.ip,
      connectedAt: new Date(h.connectedAt).toISOString(),
      lastSeenAt: new Date(h.lastSeenAt).toISOString(),
      knownDevices: h.devices.size,
      activeStreams: [...clientStreams.values()].filter((s) => s.hostId === hostId).length,
      rpcCount: h.rpcCount,
      frameCount: h.frameCount,
      bytesRelayed: h.bytesRelayed,
    }));

    const devices = [...seenDevices.values()]
      .sort((a, b) => b.lastSeenAt - a.lastSeenAt)
      .slice(0, 100)
      .map((d) => ({
        deviceId: d.deviceId,
        hostId: d.hostId,
        online: d.onlineStreams > 0,
        onlineStreams: d.onlineStreams,
        rpcCount: d.rpcCount,
        firstSeenAt: new Date(d.firstSeenAt).toISOString(),
        lastSeenAt: new Date(d.lastSeenAt).toISOString(),
      }));

    return {
      ok: true,
      service: 'hh-hub-relay',
      mode: 'zero-knowledge-e2ee-relay',
      uptimeSeconds: Math.floor((now - startedAt) / 1000),
      authPolicy: {
        hostAuthRequired: Boolean(effectiveHostToken),
        adminAuthRequired: Boolean(effectiveAdminToken),
      },
      summary: {
        onlineHosts: hostEntries.size,
        totalDevicesSeen: seenDevices.size,
        onlineDevices: [...seenDevices.values()].filter((d) => d.onlineStreams > 0).length,
        activeStreams: clientStreams.size,
        rpcCount: totals.rpcCount,
        streamFrameCount: totals.streamFrameCount,
        bytesRelayed: totals.bytesRelayed,
        rateLimitedCount: totals.rateLimitedCount,
        authRejectedCount: totals.authRejectedCount,
      },
      hosts,
      devices,
    };
  }

  const requestHandler = async (req, res) => {
    const reqUrl = new URL(req.url ?? '/', 'http://localhost');
    res.setHeader('access-control-allow-origin', '*');
    res.setHeader('access-control-allow-headers', 'content-type, authorization');
    res.setHeader('access-control-allow-methods', 'GET, POST, OPTIONS');
    if (req.method === 'OPTIONS') {
      res.writeHead(204).end();
      return;
    }

    if (req.method === 'GET' && reqUrl.pathname === '/health') {
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(
        JSON.stringify({
          ok: true,
          service: 'hh-hub-relay',
          connectedHosts: hostEntries.size,
          activeStreams: clientStreams.size,
          totalDevicesSeen: seenDevices.size,
          hostAuthRequired: Boolean(effectiveHostToken),
        }),
      );
      return;
    }

    // Lightweight online probe for paired clients (returns only online boolean for the queried hostId).
    if (req.method === 'GET' && reqUrl.pathname === '/v1/relay/host-status') {
      const hostId = reqUrl.searchParams.get('hostId') ?? '';
      if (!/^[a-f0-9]{16,64}$/i.test(hostId)) {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'invalid_host_id' }));
        return;
      }
      const entry = hostEntries.get(hostId);
      const online = Boolean(entry && entry.ws.readyState === entry.ws.OPEN);
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(JSON.stringify({ ok: true, hostId, online }));
      return;
    }

    if (req.method === 'GET' && (reqUrl.pathname === '/' || reqUrl.pathname === '/admin')) {
      const html = await readFile(join(rootDir, 'admin.html'));
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
      res.end(html);
      return;
    }

    // Admin routes strictly require adminToken
    if (req.method === 'GET' && reqUrl.pathname === '/api/stats') {
      if (!checkRole(req, reqUrl, 'admin')) {
        totals.authRejectedCount++;
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'admin_unauthorized' }));
        return;
      }
      res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
      res.end(JSON.stringify(statsSnapshot()));
      return;
    }

    const kickMatch = /^\/api\/hosts\/([a-f0-9]{16,64})\/disconnect$/i.exec(reqUrl.pathname);
    if (req.method === 'POST' && kickMatch) {
      if (!checkRole(req, reqUrl, 'admin')) {
        totals.authRejectedCount++;
        res.writeHead(401, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'admin_unauthorized' }));
        return;
      }
      const target = hostEntries.get(kickMatch[1]);
      if (target) {
        try {
          target.ws.close();
        } catch {}
        hostEntries.delete(kickMatch[1]);
      }
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ ok: true, disconnected: Boolean(target) }));
      return;
    }

    const ip = clientIpFrom(req);
    if (!allowRate(ip)) {
      res.writeHead(429, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: 'rate_limited' }));
      return;
    }

    // Client RPC route forwards opaque E2EE envelopes only to online registered Hosts.
    if (req.method === 'POST' && reqUrl.pathname === '/v1/relay/rpc') {
      const chunks = [];
      let total = 0;
      for await (const c of req) {
        total += c.length;
        if (total > MAX_BODY_BYTES) {
          res.writeHead(413, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ error: 'payload_too_large' }));
          return;
        }
        chunks.push(c);
      }
      const rawText = Buffer.concat(chunks).toString('utf8');
      onWireFrame?.('c2h_rpc', rawText);

      let body;
      try {
        body = JSON.parse(rawText);
      } catch {
        res.writeHead(400, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid_json' }));
        return;
      }

      const hostEntry = hostEntries.get(body.targetHostId);
      if (!hostEntry || hostEntry.ws.readyState !== hostEntry.ws.OPEN) {
        res.writeHead(503, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: 'host_offline' }));
        return;
      }

      totals.rpcCount++;
      totals.bytesRelayed += total;
      hostEntry.rpcCount++;
      hostEntry.bytesRelayed += total;
      hostEntry.lastSeenAt = Date.now();
      touchDevice(body.deviceId ?? body.envelope?.deviceId, body.targetHostId, { rpc: true });

      const reqId = randomUUID();
      try {
        const result = await new Promise((resolve, reject) => {
          const timer = setTimeout(() => {
            pendingRpcs.delete(reqId);
            reject(Object.assign(new Error('relay_timeout'), { status: 504 }));
          }, 20_000);
          pendingRpcs.set(reqId, { resolve, reject, timer, hostId: body.targetHostId });
          hostEntry.ws.send(
            JSON.stringify({
              kind: 'rpc_req',
              reqId,
              clientIp: ip,
              envelope: body.envelope,
            }),
          );
        });
        const outText = JSON.stringify({ envelope: result.envelope });
        const outBytes = Buffer.byteLength(outText);
        totals.bytesRelayed += outBytes;
        hostEntry.bytesRelayed += outBytes;
        onWireFrame?.('h2c_rpc', outText);
        res.writeHead(result.status ?? 200, { 'content-type': 'application/json' });
        res.end(outText);
      } catch (err) {
        res.writeHead(err?.status ?? 502, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ error: err?.message ?? 'relay_failed' }));
      }
      return;
    }

    res.writeHead(404, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ error: 'not_found' }));
  };

  const server = tls ? createHttpsServer(tls, requestHandler) : createHttpServer(requestHandler);

  const wss = new WebSocketServer({ noServer: true, maxPayload: MAX_BODY_BYTES });
  server.on('upgrade', (req, socket, head) => {
    const reqUrl = new URL(req.url ?? '/', 'http://localhost');

    if (reqUrl.pathname === '/v1/relay/host') {
      if (!checkRole(req, reqUrl, 'host')) {
        totals.authRejectedCount++;
        socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
        socket.destroy();
        return;
      }
      const hostId = reqUrl.searchParams.get('hostId');
      if (!hostId || !/^[a-f0-9]{16,64}$/i.test(hostId)) {
        socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
        socket.destroy();
        return;
      }
      const ip = clientIpFrom(req);
      wss.handleUpgrade(req, socket, head, (ws) => {
        const prev = hostEntries.get(hostId);
        if (prev && prev.ws !== ws) {
          try {
            prev.ws.close();
          } catch {}
        }
        const now = Date.now();
        const entry = {
          ws,
          ip,
          alive: true,
          connectedAt: now,
          lastSeenAt: now,
          rpcCount: prev?.rpcCount ?? 0,
          frameCount: prev?.frameCount ?? 0,
          bytesRelayed: prev?.bytesRelayed ?? 0,
          devices: prev?.devices ?? new Map(),
        };
        hostEntries.set(hostId, entry);

        ws.on('pong', () => {
          entry.alive = true;
          entry.lastSeenAt = Date.now();
        });

        ws.on('message', (raw) => {
          const text = String(raw);
          entry.alive = true;
          entry.lastSeenAt = Date.now();
          onWireFrame?.('host_ws', text);
          let packet;
          try {
            packet = JSON.parse(text);
          } catch {
            return;
          }
          if (packet.kind === 'ping') {
            if (ws.readyState === ws.OPEN) {
              ws.send(JSON.stringify({ kind: 'pong', ts: packet.ts ?? Date.now() }));
            }
            return;
          }
          if (packet.kind === 'pong') {
            return;
          }
          if (packet.kind === 'rpc_res' && packet.reqId) {
            const pending = pendingRpcs.get(packet.reqId);
            if (pending) {
              clearTimeout(pending.timer);
              pendingRpcs.delete(packet.reqId);
              pending.resolve({ status: packet.status, envelope: packet.envelope });
            }
            return;
          }
          if (packet.kind === 'stream_frame' && packet.streamId) {
            const client = clientStreams.get(packet.streamId);
            if (client && client.ws.readyState === client.ws.OPEN) {
              const outText = JSON.stringify({ envelope: packet.envelope });
              const outBytes = Buffer.byteLength(outText);
              totals.streamFrameCount++;
              totals.bytesRelayed += outBytes;
              entry.frameCount++;
              entry.bytesRelayed += outBytes;
              onWireFrame?.('h2c_stream', outText);
              client.ws.send(outText);
            }
            return;
          }
          if (packet.kind === 'stream_close' && packet.streamId) {
            const client = clientStreams.get(packet.streamId);
            if (client) {
              clientStreams.delete(packet.streamId);
              touchDevice(client.deviceId, hostId, { streamDelta: -1 });
              try {
                client.ws.close();
              } catch {}
            }
          }
        });
        ws.on('close', () => {
          if (hostEntries.get(hostId)?.ws === ws) hostEntries.delete(hostId);
          for (const [sid, st] of [...clientStreams.entries()]) {
            if (st.hostId === hostId) {
              clientStreams.delete(sid);
              touchDevice(st.deviceId, hostId, { streamDelta: -1 });
              try {
                st.ws.close();
              } catch {}
            }
          }
        });
      });
      return;
    }

    if (reqUrl.pathname === '/v1/relay/stream') {
      const hostId = reqUrl.searchParams.get('hostId');
      const deviceId = reqUrl.searchParams.get('deviceId') ?? '';
      const hostEntry = hostId ? hostEntries.get(hostId) : null;
      if (!hostEntry || hostEntry.ws.readyState !== hostEntry.ws.OPEN) {
        socket.write('HTTP/1.1 503 Service Unavailable\r\n\r\n');
        socket.destroy();
        return;
      }
      const ip = clientIpFrom(req);
      wss.handleUpgrade(req, socket, head, (ws) => {
        const streamId = randomUUID();
        clientStreams.set(streamId, { ws, hostId, deviceId, ip, openedAt: Date.now() });
        touchDevice(deviceId, hostId, { streamDelta: 1 });
        hostEntry.ws.send(JSON.stringify({ kind: 'stream_open', streamId, clientIp: ip }));

        ws.on('message', (raw) => {
          const text = String(raw);
          const bytes = Buffer.byteLength(text);
          totals.streamFrameCount++;
          totals.bytesRelayed += bytes;
          hostEntry.frameCount++;
          hostEntry.bytesRelayed += bytes;
          hostEntry.lastSeenAt = Date.now();
          onWireFrame?.('c2h_stream', text);
          try {
            const packet = JSON.parse(text);
            if (hostEntry.ws.readyState === hostEntry.ws.OPEN) {
              hostEntry.ws.send(
                JSON.stringify({ kind: 'stream_frame', streamId, envelope: packet.envelope }),
              );
            }
          } catch {}
        });
        ws.on('close', () => {
          if (clientStreams.delete(streamId)) {
            touchDevice(deviceId, hostId, { streamDelta: -1 });
            if (hostEntry.ws.readyState === hostEntry.ws.OPEN) {
              hostEntry.ws.send(JSON.stringify({ kind: 'stream_close', streamId }));
            }
          }
        });
      });
      return;
    }

    socket.destroy();
  });

  const heartbeatTimer =
    heartbeatMs > 0
      ? setInterval(() => {
          for (const [hostId, entry] of [...hostEntries.entries()]) {
            if (!entry.alive) {
              hostEntries.delete(hostId);
              try {
                entry.ws.terminate();
              } catch {}
              continue;
            }
            entry.alive = false;
            try {
              if (entry.ws.readyState === entry.ws.OPEN) entry.ws.ping();
            } catch {
              hostEntries.delete(hostId);
              try {
                entry.ws.terminate();
              } catch {}
            }
          }
        }, heartbeatMs)
      : null;

  await new Promise((resolveListen) => server.listen(port, host, resolveListen));
  const addr = server.address();
  const scheme = tls ? 'https' : 'http';
  const displayHost = host === '0.0.0.0' ? '127.0.0.1' : host;
  return {
    url: `${scheme}://${displayHost}:${addr.port}`,
    adminUrl: `${scheme}://${displayHost}:${addr.port}/admin${effectiveAdminToken ? `?token=${encodeURIComponent(effectiveAdminToken)}` : ''}`,
    tls: Boolean(tls),
    port: addr.port,
    hostToken: effectiveHostToken || null,
    adminToken: effectiveAdminToken || null,
    stats: statsSnapshot,
    async close() {
      if (heartbeatTimer) clearInterval(heartbeatTimer);
      for (const p of pendingRpcs.values()) {
        clearTimeout(p.timer);
        p.reject(new Error('hub_closed'));
      }
      pendingRpcs.clear();
      for (const h of hostEntries.values()) h.ws.close();
      for (const st of clientStreams.values()) st.ws.close();
      wss.close();
      await new Promise((r) => server.close(r));
    },
  };
}
