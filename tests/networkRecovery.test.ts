import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { NetworkChanges } from '../src/main/clientA/clientNetwork';
import { QuicRecovery } from '../src/main/clientA/quicRecovery';
import { summarizeLogs } from '../src/shared/logSummary';
import type { LogEntry } from '../src/shared/types';

const a = 'net|1|wifi/192.168.1.1/192.168.1.3';
const b = 'net|0|wifi/192.168.2.1/192.168.2.3';
const lost = 'net|0|';
const tick = (ms: number) => vi.advanceTimersByTimeAsync(ms);
beforeEach(() => { vi.useFakeTimers(); });
afterEach(() => { vi.useRealTimers(); });

it('debounces DHCP churn, catches a restored path even when the address is reused', () => {
  const monitor = new NetworkChanges();
  const events = [a, a, lost, a, a, b, b, lost, lost, lost, a, a, a].map(line => monitor.sample(line));
  expect(events.filter(Boolean)).toEqual(['changed', 'offline', 'restored']);
});

it('never treats failed NCSI or an unreadable sample as a network loss', () => {
  const monitor = new NetworkChanges();
  const down = a.replace('|1|', '|0|');
  expect([a, a, down, down, 'unknown', 'unknown', 'unknown', a, a]
    .map(x => monitor.sample(x)).filter(Boolean)).toEqual(['online']);
});

it('supports a local-only relay at startup but notices when a previously routed link loses its gateway', () => {
  const monitor = new NetworkChanges();
  expect(['local', 'local', lost, lost, 'local', 'local', a, a, 'local', 'local']
    .map(x => monitor.sample(x)).filter(Boolean)).toEqual(['offline', 'restored', 'changed', 'offline']);
});

it('resumes ordinary retry when the observer stops reporting while paused', () => {
  const monitor = new NetworkChanges();
  expect([lost, lost, 'unknown', 'unknown', 'unknown'].map(x => monitor.sample(x)).filter(Boolean))
    .toEqual(['offline', 'unknown']);
});

it('uses fast capped retry without SSH and switches to low-frequency checks with healthy SSH', async () => {
  const probe = vi.fn(async () => false);
  const recovery = new QuicRecovery(probe, vi.fn());
  let calls = 0;
  for (const [healthy, seconds] of [[false, [3, 5, 10, 15, 30, 30]], [true, [15, 30, 60, 120, 300, 300]]] as const) {
    recovery.update(healthy);
    for (const delay of seconds) {
      await tick(delay * 1000 - 1);
      expect(probe).toHaveBeenCalledTimes(calls);
      recovery.update(healthy);
      await tick(1);
      expect(probe).toHaveBeenCalledTimes(++calls);
    }
  }
  recovery.stop();
  await tick(600_000);
  expect(probe).toHaveBeenCalledTimes(calls);
});

it('cancels a probe for the previous network and waits for cleanup before rechecking', async () => {
  const done = vi.fn();
  let finish!: (ok: boolean) => void;
  const probe = vi.fn((_signal: AbortSignal) => new Promise<boolean>(resolve => { finish = resolve; }));
  const recovery = new QuicRecovery(probe, done);
  recovery.update(true, true);
  await tick(0);
  recovery.update(false, true);
  await tick(100_000);
  expect(probe).toHaveBeenCalledTimes(1);
  expect(probe.mock.calls[0][0].aborted).toBe(true);
  finish(true);
  await tick(1);
  expect(done).not.toHaveBeenCalled();
  expect(probe).toHaveBeenCalledTimes(2);
  finish(true);
  await tick(600_000);
  expect(done).toHaveBeenCalledTimes(1);
  expect(probe).toHaveBeenCalledTimes(2);
});

it('waits for temporary client cleanup on stop and drops any late success', async () => {
  const recovered = vi.fn();
  const recovery = new QuicRecovery(signal => new Promise(resolve => {
    signal.addEventListener('abort', () => setTimeout(() => resolve(true), 500));
  }), recovered);
  recovery.update(false, true);
  await tick(0);
  const stopped = vi.fn();
  const cleanup = recovery.stop().then(stopped);
  await tick(499);
  expect(stopped).not.toHaveBeenCalled();
  await tick(1);
  await cleanup;
  expect(stopped).toHaveBeenCalledOnce();
  expect(recovered).not.toHaveBeenCalled();
});

it('keeps raw events and separates DNS, proxy EOF, fatal errors and subsequent incidents', () => {
  const message = '[sing-box] ERROR [1 0ms] connection: open connection to example.org:443 using outbound/socks[chatgpt-relay]: EOF';
  const logs: LogEntry[] = Array.from({ length: 194 }, (_, i) => ({
    id: String(i), timestamp: i, source: 'clientA', level: 'warn',
    message: i % 2 ? message : message.replace('open connection to example.org:443', 'listen packet connection'),
  }));
  const dns = '[sing-box] ERROR dns: exchange failed for example.org. IN A: dial TCP connection: EOF';
  logs.push({ ...logs[0], id: 'dns', message: dns }, { ...logs[1], id: 'fatal', level: 'error' },
    { ...logs[1], id: 'later', timestamp: 60_000 });
  const summary = summarizeLogs(logs);
  expect(summary).toMatchObject({ warnings: 3, errors: 1 });
  expect(summary.rows[0].message).toContain('194 次');
  expect(summary.rows[1].message).toContain('DNS');
  expect(summary.rows[2].message).toBe(message);
  expect(logs[1].message).toBe(message);
});
