import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { checkIsAdmin, elevateOnLaunch } from '../src/main/platform/privilege';
import { runPowerShell } from '../src/main/platform/shell';

const app = vi.hoisted(() => ({
  isPackaged: true, quit: vi.fn(), releaseSingleInstanceLock: vi.fn(),
  requestSingleInstanceLock: vi.fn(() => true),
}));
vi.mock('electron', () => ({ app }));
vi.mock('../src/main/platform/shell', () => ({ IS_WINDOWS: true, runPowerShell: vi.fn(), execCmd: vi.fn() }));

const argv = process.argv;
const ok = { code: 0, stdout: 'OK', stderr: '' };
const ps = vi.mocked(runPowerShell);

beforeEach(async () => {
  vi.useFakeTimers();
  process.argv = ['relay.exe'];
  app.isPackaged = true;
  ps.mockResolvedValueOnce({ ...ok, stdout: 'False\r\n' });
  await checkIsAdmin(true);
});
afterEach(() => {
  process.argv = argv;
  vi.resetAllMocks();
  vi.useRealTimers();
});

it('requests UAC once and preserves autostart without forcing a role', async () => {
  process.argv.push('--autostart', '--unexpected');
  ps.mockResolvedValueOnce(ok);
  expect((await elevateOnLaunch())?.ok).toBe(true);
  const script = ps.mock.calls[1][0];
  expect(script).toContain('-Verb RunAs');
  expect(script).toContain('--autostart');
  expect(script).toContain('--elevated-relaunch');
  expect(script).not.toContain('--role=');
  expect(script).not.toContain('--unexpected');
  expect(app.releaseSingleInstanceLock).toHaveBeenCalledOnce();
  await vi.advanceTimersByTimeAsync(350);
  expect(app.quit).toHaveBeenCalledOnce();
});

it('preserves a requested role and can continue as a standard user after cancellation', async () => {
  process.argv.push('--role=clientA');
  app.requestSingleInstanceLock.mockReturnValue(true);
  ps.mockResolvedValueOnce({ code: 1, stdout: '', stderr: 'cancelled' });
  expect((await elevateOnLaunch())?.ok).toBe(false);
  expect(ps.mock.calls[1][0]).toContain('--role=clientA');
  expect(app.requestSingleInstanceLock).toHaveBeenCalledOnce();
  expect(app.quit).not.toHaveBeenCalled();
});

it('never loops, elevates dev builds or repeats an already elevated launch', async () => {
  process.argv.push('--elevated-relaunch');
  expect(await elevateOnLaunch()).toBeUndefined();
  process.argv.pop();
  app.isPackaged = false;
  expect(await elevateOnLaunch()).toBeUndefined();
  app.isPackaged = true;
  ps.mockResolvedValueOnce({ ...ok, stdout: 'True' });
  await checkIsAdmin(true);
  expect(await elevateOnLaunch()).toBeUndefined();
  expect(app.releaseSingleInstanceLock).not.toHaveBeenCalled();
});
