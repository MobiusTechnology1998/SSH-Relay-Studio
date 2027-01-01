import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'child_process';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import type { NetworkChange } from '../src/main/clientA/clientNetwork';
import { TunnelManager } from '../src/main/clientA/tunnelManager';
import { probeQuicTunnelHealth } from '../src/main/clientA/healthProbe';
import { isLocalPortListening } from '../src/main/platform/shell';
import type { NodeProfile } from '../src/shared/types';

const env = vi.hoisted(() => ({ directory: '', watchers: [] as ((event: NetworkChange) => void)[] }));
vi.mock('electron', () => ({ app: { getPath: () => env.directory } }));
vi.mock('child_process', () => ({ spawn: vi.fn() }));
vi.mock('../src/main/clientA/clientNetwork', () => ({
  watchNetwork(fn: (event: NetworkChange) => void) { env.watchers.push(fn); return () => {}; },
}));
vi.mock('../src/main/platform/binaryMgr', () => ({
  inspectHysteriaBinary: async () => ({ installed: true, path: 'hysteria' }),
}));
vi.mock('../src/main/platform/shell', () => ({
  IS_WINDOWS: false, isLocalPortListening: vi.fn(), resolveOpenSshBinary: () => 'ssh',
  testTcpConnection: async () => ({ reachable: false, detail: 'ENETUNREACH' }),
}));
vi.mock('../src/main/clientA/healthProbe', () => ({
  probeTunnelHealth: async () => ({ ok: true, latencyMs: 12 }), probeQuicTunnelHealth: vi.fn(),
}));
vi.mock('../src/main/clientA/localProxyBalancer', () => ({
  findFreeLocalPort: async () => 4321,
  LocalProxyBalancer: class {
    setMixedHttpBridge() {} async start() {} async stop() {} removeBackend() {} upsertBackend() {}
    getStats() { return { activeConnections: 0, totalBytesUp: 0, totalBytesDown: 0, perBackendActive: {} }; }
  },
}));
vi.mock('../src/main/logger', () => ({
  logger: { add: vi.fn(), info: vi.fn(), warn: vi.fn(), success: vi.fn(), error: vi.fn() },
}));

class Child extends EventEmitter {
  stdout = new EventEmitter();
  stderr = new EventEmitter();
  exitCode: number | null = null;
  constructor(public pid: number, public name: string) { super(); }
  kill = vi.fn(() => { this.exitCode = 1; this.emit('exit', 1); });
}
const node: NodeProfile = {
  id: 'test', name: 'test', host: '203.0.113.1', sshPort: 22, username: 'demo',
  mode: 'socks5', localPort: 1080, remoteProxyPort: 7890, privateKeyPath: '',
  engine: 'hysteria2', quicAuthToken: 'test', poolSize: 1, healthCheckEnabled: false,
};
const tick = (ms = 0) => vi.advanceTimersByTimeAsync(ms);
const change = (event: NetworkChange) => env.watchers.at(-1)!(event);
const success = { ok: true, latencyMs: 10, detail: 'ok' };
let manager: TunnelManager;
let children: Child[];

beforeEach(() => {
  vi.useFakeTimers();
  env.directory = fs.mkdtempSync(path.join(os.tmpdir(), 'relay-recovery-'));
  env.watchers = [];
  manager = new TunnelManager();
  children = [];
  vi.mocked(isLocalPortListening).mockImplementation(async port => port !== node.localPort);
  vi.mocked(probeQuicTunnelHealth).mockResolvedValue(success);
  vi.mocked(spawn).mockImplementation(file => {
    const child = new Child(100 + children.length, String(file));
    children.push(child);
    return child as unknown as ReturnType<typeof spawn>;
  });
});

afterEach(async () => {
  await manager.stop();
  vi.useRealTimers();
  vi.resetAllMocks();
  fs.rmSync(env.directory, { recursive: true, force: true });
});

async function fallback() {
  await manager.start(node);
  children[0].kill();
  await tick(1300);
  children[1].kill();
  await tick(600);
  expect(manager.getStatus()).toMatchObject({ state: 'connected', fallbackActive: true });
  expect(children.map(c => c.name)).toEqual(['hysteria', 'hysteria', 'ssh']);
}

it('suspends the QUIC retry during DHCP loss and starts the original engine on recovery', async () => {
  await manager.start(node);
  children[0].kill();
  change('offline');
  await tick(70_000);
  expect(manager.getStatus()).toMatchObject({ state: 'reconnecting', waitingForNetwork: true, nextRetryAt: null });
  expect(children).toHaveLength(1);
  change('restored');
  await tick(1600);
  expect(manager.getStatus()).toMatchObject({ state: 'connected', activeEngine: 'hysteria2', reconnectCount: 0 });
  env.watchers[0]('offline');
  expect(manager.getStatus().state).toBe('connected');
});

it('wakes failed SSH backoff and cancels the old session timers on recovery', async () => {
  await fallback();
  children[2].kill();
  change('offline');
  await tick(310_000);
  expect(children).toHaveLength(3);
  change('restored');
  await tick(5000);
  expect(children.map(c => c.name)).toEqual(['hysteria', 'hysteria', 'ssh', 'hysteria']);
  expect(manager.getStatus()).toMatchObject({ state: 'connected', fallbackActive: false });
});

it('keeps healthy SSH during isolated checks and promotes only verified QUIC', async () => {
  await fallback();
  vi.mocked(probeQuicTunnelHealth).mockResolvedValueOnce({ ...success, ok: false });
  change('changed');
  await tick(2300);
  expect(manager.getStatus().fallbackActive).toBe(true);
  expect(children[2].kill).not.toHaveBeenCalled();
  expect(children[3].kill).toHaveBeenCalledOnce();
  change('online');
  await tick(4000);
  expect(children[2].kill).toHaveBeenCalledOnce();
  expect(manager.getStatus()).toMatchObject({ state: 'connected', activeEngine: 'hysteria2' });
  expect(fs.readdirSync(env.directory).some(name => name.includes('recovery'))).toBe(false);
});

it('a manual disconnect aborts an active recovery client and blocks stale callbacks', async () => {
  await fallback();
  change('changed');
  await tick(500);
  await manager.stop();
  change('restored');
  await tick(600_000);
  expect(children[3].kill).toHaveBeenCalledOnce();
  expect(children).toHaveLength(4);
  expect(manager.getStatus().state).toBe('disconnected');
});

it('checks a healthy QUIC path without disconnecting, replaces a stale one', async () => {
  await manager.start(node);
  await tick(1600);
  change('changed');
  await tick();
  expect(children[0].kill).not.toHaveBeenCalled();
  vi.mocked(probeQuicTunnelHealth).mockResolvedValueOnce({ ...success, ok: false });
  change('changed');
  await tick(1600);
  expect(children).toHaveLength(2);
  expect(manager.getStatus().state).toBe('connected');
});

it('does not restart after a manual stop during a suspended session or an in-flight port check', async () => {
  await manager.start(node);
  change('offline');
  await tick();
  let finish!: (value: boolean) => void;
  vi.mocked(isLocalPortListening).mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
  change('restored');
  await tick();
  await manager.stop();
  finish(false);
  change('restored');
  await tick(60_000);
  expect(children).toHaveLength(1);
  expect(manager.getStatus()).toMatchObject({ state: 'disconnected', waitingForNetwork: false });
});

it('never enables QUIC for an SSH-only node when the network returns', async () => {
  await manager.start({ ...node, engine: 'openssh' });
  await tick(600);
  change('offline');
  await tick(60_000);
  change('restored');
  await tick(600);
  expect(children.map(c => c.name)).toEqual(['ssh', 'ssh']);
  expect(manager.getStatus()).toMatchObject({ state: 'connected', activeEngine: 'openssh' });
});

it('falls back to normal retries if monitoring fails while offline', async () => {
  await manager.start(node);
  change('offline');
  await tick(1000);
  change('unknown');
  await tick(2000);
  expect(manager.getStatus()).toMatchObject({ state: 'connected', waitingForNetwork: false });
});

it('ignores a late failed path check after the user switches nodes', async () => {
  await manager.start(node);
  await tick(1600);
  let finish!: (result: typeof success) => void;
  vi.mocked(probeQuicTunnelHealth).mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }));
  change('changed');
  await manager.start({ ...node, id: 'new' });
  finish({ ...success, ok: false });
  await tick(2000);
  expect(manager.getStatus()).toMatchObject({ state: 'connected', nodeId: 'new' });
  expect(children).toHaveLength(2);
});

it('probes QUIC again quickly when there are no usable SSH workers', async () => {
  await fallback();
  vi.mocked(isLocalPortListening).mockImplementation(async port => port === 4321 && children.at(-1)?.name === 'hysteria');
  children[2].kill();
  await tick(2999);
  expect(children.at(-1)?.name).toBe('ssh');
  await tick(1);
  expect(children.at(-1)?.name).toBe('hysteria');
  await tick(4000);
  expect(manager.getStatus()).toMatchObject({ state: 'connected', activeEngine: 'hysteria2' });
});
