import { WakeCheck } from '../src/main/clientA/wakeCheck';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { tunnelManager as manager } from '../src/main/clientA/tunnelManager';
import { QuicTunnelEngine, probeQuicRecoverability } from '../src/main/clientA/quicEngine';
import { probeQuicTunnelHealth, probeTunnelHealth } from '../src/main/clientA/healthProbe';
import type { NodeProfile } from '../src/shared/types';

vi.mock('../src/main/platform/binaryMgr', () => ({ inspectHysteriaBinary: async () => ({ installed: true, path: 'test' }) }));
vi.mock('electron', () => ({ app: {} }));
vi.mock('../src/main/logger', () => ({
  logger: { info: vi.fn(), warn: vi.fn(), success: vi.fn(), error: vi.fn() },
}));
vi.mock('../src/main/platform/shell', () => ({ isLocalPortListening: async () => true }));
vi.mock('../src/main/clientA/healthProbe', () => ({
  probeQuicTunnelHealth: vi.fn(), probeTunnelHealth: vi.fn(),
}));
vi.mock('../src/main/clientA/quicEngine', async importOriginal => ({
  ...await importOriginal<typeof import('../src/main/clientA/quicEngine')>(),
  probeQuicRecoverability: vi.fn(),
}));

const node = {
  engine: 'hysteria2', host: 'localhost', mode: 'socks5', localPort: 1080,
  username: 'test', privateKeyPath: '', sshPort: 22,
} as NodeProfile;
const failed = { ok: false, latencyMs: null, detail: 'timeout' };
beforeEach(() => { manager['lastResumeAt'] = 0; vi.clearAllMocks(); vi.useFakeTimers(); });
afterEach(async () => {
  manager['workers'].clear();
  await manager.stop(true);
  vi.restoreAllMocks();
  vi.clearAllTimers();
  vi.useRealTimers();
});

async function fallback() {
  vi.spyOn(manager['balancer'], 'start').mockResolvedValue();
  vi.spyOn(manager as any, 'launchWorkerForSlot').mockResolvedValue(undefined);
  const restart = vi.spyOn(manager, 'start').mockResolvedValue({ ok: true, message: '' });
  vi.mocked(probeQuicRecoverability).mockResolvedValue(true);
  await manager['startOpenSshPool'](node, true);
  return restart;
}

it('requires consecutive recovery checks and waits for pending clients', async () => {
  const restart = await fallback();
  const tick = () => vi.advanceTimersByTimeAsync(300_000);
  await tick();
  expect(restart).not.toHaveBeenCalled();
  vi.mocked(probeQuicRecoverability).mockResolvedValueOnce(false);
  await tick();
  await tick();
  expect(restart).not.toHaveBeenCalled();
  const sockets = manager['balancer']['openSockets'];
  const pending = new (await import('node:net')).Socket();
  sockets.add(pending);
  await tick();
  expect(restart).not.toHaveBeenCalled();
  sockets.delete(pending);
  pending.destroy();
  await tick();
  expect(restart).toHaveBeenCalledOnce();
});

it.each([true, false])('requires two SSH wake failures, periodic checks %s', async enabled => {
  await fallback();
  manager['activeNode'] = { ...node, healthCheckEnabled: enabled };
  const kill = vi.spyOn(manager as any, 'killChildProcess').mockResolvedValue(undefined);
  manager['workers'].set('a', { id: 'a', checks: new WakeCheck(), child: {}, state: 'healthy', consecutiveHealthFailures: 0 } as any);
  vi.mocked(probeTunnelHealth).mockResolvedValue(failed);
  manager.handleSystemResume();
  await vi.advanceTimersByTimeAsync(1600);
  expect(probeTunnelHealth).toHaveBeenCalled();
  expect(kill).not.toHaveBeenCalled();
  await vi.advanceTimersByTimeAsync(4000);
  expect(kill).toHaveBeenCalledOnce();
});

it('aborts failback when the session changes during listener shutdown', async () => {
  const restart = await fallback();
  let release!: () => void;
  const closed = new Promise<void>(resolve => { release = resolve; });
  const stop = vi.spyOn(manager['balancer'], 'stop').mockReturnValueOnce(closed);
  await vi.advanceTimersByTimeAsync(600000);
  expect(stop).toHaveBeenCalledOnce();
  expect(restart).not.toHaveBeenCalled();
  await manager.stop(true);
  release();
  await vi.advanceTimersByTimeAsync(1);
  expect(restart).not.toHaveBeenCalled();
});

function runningQuic(profile = node) {
  const engine = new QuicTunnelEngine({ onStatusUpdate: vi.fn(), onFallbackToSsh: vi.fn() });
  const child = {} as import('child_process').ChildProcess;
  Object.assign(engine, { desiredRunning: true, activeNode: profile, child });
  const kill = vi.spyOn(engine as any, 'killChild').mockResolvedValue(undefined);
  engine['startHealthLoop'](child, profile, 1234, 0);
  return { engine, kill };
}

it('preserves a healthy QUIC process on resume', async () => {
  const { engine, kill } = runningQuic();
  vi.mocked(probeQuicTunnelHealth).mockResolvedValue({ ok: true, latencyMs: 5, detail: '' });
  engine.handleSystemResume();
  await vi.advanceTimersByTimeAsync(2000);
  expect(probeQuicTunnelHealth).toHaveBeenCalledOnce();
  expect(kill).not.toHaveBeenCalled();
});

it.each([false, true])('ignores raw proxy bytes when deciding failure: %s', async flowing => {
  const { engine, kill } = runningQuic();
  vi.mocked(probeQuicTunnelHealth).mockImplementation(async () => {
    if (flowing) engine['balancer']['totalBytesDown'] += 8192;
    return failed;
  });
  await vi.advanceTimersByTimeAsync(25_100);
  expect(kill).toHaveBeenCalledOnce();
});

it.each([true, false])('confirms a dead QUIC session on wake, periodic checks %s', async enabled => {
  const { engine, kill } = runningQuic({ ...node, healthCheckEnabled: enabled, healthCheckIntervalSec: 120 });
  vi.mocked(probeQuicTunnelHealth).mockResolvedValue(failed);
  engine.handleSystemResume();
  await vi.advanceTimersByTimeAsync(5400);
  expect(kill).not.toHaveBeenCalled();
  await vi.advanceTimersByTimeAsync(200);
  expect(kill).toHaveBeenCalledOnce();
});

it('ignores stale probes and clears failures on a successful wake retry', async () => {
  const { engine, kill } = runningQuic();
  let finish!: (result: typeof failed) => void;
  vi.mocked(probeQuicTunnelHealth)
    .mockImplementationOnce(() => new Promise(resolve => { finish = resolve; }))
    .mockResolvedValueOnce(failed)
    .mockResolvedValue({ ok: true, latencyMs: 5, detail: '' });
  await vi.advanceTimersByTimeAsync(600);
  engine.handleSystemResume();
  await vi.advanceTimersByTimeAsync(1600);
  finish(failed);
  await vi.advanceTimersByTimeAsync(4000);
  expect(probeQuicTunnelHealth).toHaveBeenCalledTimes(3);
  expect(engine['consecutiveHealthFailures']).toBe(0);
  expect(kill).not.toHaveBeenCalled();
});

it('cancels the wake retry on stop', async () => {
  const { engine } = runningQuic();
  vi.mocked(probeQuicTunnelHealth).mockResolvedValue(failed);
  engine.handleSystemResume();
  await vi.advanceTimersByTimeAsync(1600);
  await engine.stop();
  await vi.advanceTimersByTimeAsync(5000);
  expect(probeQuicTunnelHealth).toHaveBeenCalledOnce();
});

it('expedites pending backoff exactly once on wake', async () => {
  const { engine } = runningQuic();
  engine['clearTimers']();
  engine['child'] = null;
  engine['reconnectCount'] = 6;
  const spawn = vi.spyOn(engine as any, 'spawnClient').mockImplementation(() => {});
  await engine['handleFailure'](0, 'timeout');
  engine.handleSystemResume();
  await vi.advanceTimersByTimeAsync(1600);
  expect(spawn).toHaveBeenCalledOnce();
  expect(engine['consecutiveStartupFailures']).toBe(0);
  await vi.advanceTimersByTimeAsync(60000);
  expect(spawn).toHaveBeenCalledOnce();
});
