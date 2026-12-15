import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { tunnelManager as manager } from '../src/main/clientA/tunnelManager';
import { QuicTunnelEngine, probeQuicRecoverability } from '../src/main/clientA/quicEngine';
import { probeQuicTunnelHealth, probeTunnelHealth } from '../src/main/clientA/healthProbe';
import type { NodeProfile } from '../src/shared/types';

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
beforeEach(() => { vi.clearAllMocks(); vi.useFakeTimers(); });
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

it('does not kill SSH after one failed wake check', async () => {
  await fallback();
  const kill = vi.spyOn(manager as any, 'killChildProcess').mockResolvedValue(undefined);
  manager['workers'].set('a', { id: 'a', child: {}, state: 'healthy', consecutiveHealthFailures: 0 } as any);
  vi.mocked(probeTunnelHealth).mockResolvedValue(failed);
  manager.handleSystemResume();
  await vi.advanceTimersByTimeAsync(1600);
  expect(probeTunnelHealth).toHaveBeenCalled();
  expect(kill).not.toHaveBeenCalled();
});

function runningQuic() {
  const engine = new QuicTunnelEngine({ onStatusUpdate: vi.fn(), onFallbackToSsh: vi.fn() });
  const child = {} as import('child_process').ChildProcess;
  Object.assign(engine, { desiredRunning: true, activeNode: node, child });
  const kill = vi.spyOn(engine as any, 'killChild').mockResolvedValue(undefined);
  engine['startHealthLoop'](child, node, 1234, 0);
  return { engine, kill };
}

it('preserves a healthy QUIC process on resume', async () => {
  const { engine, kill } = runningQuic();
  vi.mocked(probeQuicTunnelHealth).mockResolvedValue({ ok: true, latencyMs: 5, detail: '' });
  engine.handleSystemResume();
  await vi.advanceTimersByTimeAsync(2000);
  expect(probeQuicTunnelHealth).toHaveBeenCalledTimes(2);
  expect(kill).not.toHaveBeenCalled();
});

it.each([false, true])('bounds extra confirmation when downstream advances: %s', async flowing => {
  const { engine, kill } = runningQuic();
  vi.mocked(probeQuicTunnelHealth).mockImplementation(async () => {
    if (flowing) engine['balancer']['totalBytesDown'] += 8192;
    return failed;
  });
  await vi.advanceTimersByTimeAsync(25_100);
  expect(kill).toHaveBeenCalledTimes(flowing ? 0 : 1);
  if (flowing) {
    await vi.advanceTimersByTimeAsync(25_000);
    expect(kill).toHaveBeenCalledOnce();
  }
});
