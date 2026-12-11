import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import WebSocket from 'ws';
import {
  connectHostToHub,
  createRelayChannel,
  createSecureHost,
  createSecureTransport,
  generateIdentity,
  pairDevice,
} from '../../hh-secure-transport/src/index.mjs';
import { startHubRelayServer } from '../server.mjs';

test('Zero-Knowledge Hub Relay isolates hostToken & adminToken, relays E2EE RPC/WS without clientToken, and never sees plaintext', async (t) => {
  const dir = await mkdtemp(join(tmpdir(), 'hh-hub-relay-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));

  const captured = [];
  const relay = await startHubRelayServer({
    host: '127.0.0.1',
    port: 0,
    hostToken: 'host-secret-token',
    adminToken: 'admin-secret-token',
    onWireFrame: (k, raw) => captured.push(`${k}:${raw}`),
  });
  t.after(() => relay.close());

  // Health endpoint works without auth.
  const health0 = await (await fetch(`${relay.url}/health`)).json();
  assert.equal(health0.ok, true);
  assert.equal(health0.connectedHosts, 0);

  // Unknown hostId rejected with 503 host_offline; admin stats reject missing/hostToken with 401.
  const offlineRes = await fetch(`${relay.url}/v1/relay/rpc`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ targetHostId: 'deadbeefdeadbeef', envelope: {} }),
  });
  assert.equal(offlineRes.status, 503);
  assert.equal((await fetch(`${relay.url}/api/stats`)).status, 401);
  assert.equal(
    (await fetch(`${relay.url}/api/stats`, { headers: { authorization: 'Bearer host-secret-token' } })).status,
    401,
  );

  // Spin up Host and connect outbound to Relay.
  const host = await createSecureHost({
    stateDir: dir,
    async dispatchRpc({ method, path, body }) {
      return { ok: true, method, path, echo: body };
    },
    openUpstreamSync({ onEvent }) {
      const timer = setTimeout(() => onEvent({ type: 'ready', cursor: '10' }), 10);
      return { close: () => clearTimeout(timer) };
    },
  });
  t.after(() => host.closeAll());

  let hostConnected = false;
  const conn = connectHostToHub({
    relayUrl: relay.url,
    relayAuthToken: 'host-secret-token',
    secureHost: host,
    WebSocketImpl: WebSocket,
    onState: (s) => {
      if (s === 'connected') hostConnected = true;
    },
  });
  t.after(() => conn.close());

  for (let i = 0; i < 40 && !hostConnected; i++) {
    await new Promise((r) => setTimeout(r, 20));
  }
  assert.equal(hostConnected, true);

  const health1 = await (await fetch(`${relay.url}/health`)).json();
  assert.equal(health1.connectedHosts, 1);

  const invite = host.createPairInvite({ relayUrl: relay.url });
  const device = await generateIdentity();
  const channel = createRelayChannel({
    relayUrl: relay.url,
    hostId: invite.hostId,
    deviceId: device.id,
    WebSocketImpl: WebSocket,
  });

  await pairDevice({
    hostId: invite.hostId,
    hostSignPublic: invite.hostSignPublic,
    hostDhPublic: invite.hostDhPublic,
    pairCode: invite.pairCode,
    deviceIdentity: device,
    deviceName: 'RelayUnitPhone',
    channel,
  });

  const transport = await createSecureTransport({
    hostId: invite.hostId,
    hostSignPublic: invite.hostSignPublic,
    deviceIdentity: device,
    channel,
  });
  t.after(() => transport.close());

  const SECRET = 'PUBLIC_HUB_TEST_SECRET_PAYLOAD_777';
  const rpcRes = await transport.chat.request('/v1/chat/conversations/main', 'POST', { text: SECRET });
  assert.equal(rpcRes.echo.text, SECRET);

  // Verify encrypted WS sync delivery over Hub.
  const readyEvent = await new Promise((resolve, reject) => {
    const sock = transport.sync(undefined, {
      message(ev) {
        sock.close();
        resolve(ev);
      },
      error: reject,
      close() {},
    });
  });
  assert.deepEqual(readyEvent, { type: 'ready', cursor: '10' });

  // Verify Admin HTML + real-time /api/stats (Hosts, Devices, RPC count, Relayed bytes)
  const adminHtml = await (await fetch(relay.adminUrl)).text();
  assert.ok(adminHtml.includes('Zero-Knowledge E2EE Relay'));

  const statsRes = await fetch(`${relay.url}/api/stats`, {
    headers: { authorization: 'Bearer admin-secret-token' },
  });
  assert.equal(statsRes.status, 200);
  const stats = await statsRes.json();
  assert.equal(stats.summary.onlineHosts, 1);
  assert.equal(stats.summary.totalDevicesSeen, 1);
  assert.ok(stats.summary.rpcCount >= 3);
  assert.ok(stats.summary.bytesRelayed > 0);
  assert.equal(stats.hosts[0].hostId, host.hostId);
  assert.equal(stats.devices[0].deviceId, device.id);

  // Zero-Knowledge verification: Hub saw ciphertext, never plaintext/pairCode/deviceName.
  const wire = captured.join('\n');
  assert.ok(captured.length >= 6);
  assert.equal(wire.includes(SECRET), false);
  assert.equal(wire.includes(invite.pairCode), false);
  assert.equal(wire.includes('RelayUnitPhone'), false);

  // Verify admin disconnect endpoint drops host cleanly
  const kickRes = await fetch(`${relay.url}/api/hosts/${host.hostId}/disconnect`, {
    method: 'POST',
    headers: { authorization: 'Bearer admin-secret-token' },
  });
  assert.equal((await kickRes.json()).disconnected, true);
});
