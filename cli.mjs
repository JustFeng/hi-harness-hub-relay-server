#!/usr/bin/env node
import { readFile } from 'node:fs/promises';
import { startHubRelayServer } from './server.mjs';

const args = process.argv.slice(2);
function flag(name, fallback = '') {
  const idx = args.indexOf(`--${name}`);
  if (idx >= 0 && args[idx + 1] && !args[idx + 1].startsWith('--')) return args[idx + 1];
  return fallback;
}

const host = flag('host', process.env.HUB_HOST ?? '0.0.0.0');
const port = Number(flag('port', process.env.HUB_PORT ?? '8787'));
const hostToken = flag('host-token', process.env.HUB_HOST_TOKEN ?? '');
const adminToken = flag('admin-token', process.env.HUB_ADMIN_TOKEN ?? '');
const certPath = flag('cert', process.env.HUB_TLS_CERT ?? '');
const keyPath = flag('key', process.env.HUB_TLS_KEY ?? '');

const tls =
  certPath && keyPath
    ? { cert: await readFile(certPath), key: await readFile(keyPath) }
    : undefined;

const relay = await startHubRelayServer({
  host,
  port,
  tls,
  hostToken: hostToken || undefined,
  adminToken: adminToken || undefined,
});

console.info(`Zero-Knowledge Hub Relay listening on ${host}:${relay.port} (${relay.tls ? 'HTTPS/WSS' : 'HTTP/WS'})`);
console.info(`  Admin UI:    ${relay.adminUrl}`);
console.info(`  Health:      GET  ${relay.url}/health`);
console.info(`  Host WS:     WS   ${relay.url.replace(/^http/, 'ws')}/v1/relay/host?hostId=<hostId>`);
console.info(`  Client RPC:  POST ${relay.url}/v1/relay/rpc`);
console.info(`  Client WS:   WS   ${relay.url.replace(/^http/, 'ws')}/v1/relay/stream?hostId=<hostId>`);
console.info('');
console.info('Credentials (auto-generated when not provided via flags/env):');
console.info(`  Host Auth Token (--host-token, paste into hh-hub-connector): ${relay.hostToken}`);
console.info(`  Admin Token     (--admin-token, for /admin dashboard):       ${relay.adminToken}`);
console.info('  Client Auth:    Enforced end-to-end by Runtime Host via one-time QR pairCode + Ed25519 device keys.');

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, async () => {
    await relay.close();
    process.exit(0);
  });
}
