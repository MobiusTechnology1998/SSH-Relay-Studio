import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { detectCommonDesktopApps, launchProxiedApp } from '../src/main/clientA/appLauncher';
import { runPowerShell } from '../src/main/platform/shell';
import { spawn } from 'child_process';

vi.mock('../src/main/platform/shell', () => ({ IS_WINDOWS: true, runPowerShell: vi.fn() }));
vi.mock('child_process', () => ({ spawn: vi.fn() }));

const exe = 'C:\\Program Files\\WindowsApps\\OpenAI.ChatGPT-Desktop_1.2026.1.0_x64__2p2nqsd0c76g0\\app\\ChatGPT.exe';
const node = { mode: 'socks5', localPort: 1080, engine: 'hysteria2' } as const;
const profile = { id: 'test', name: 'ChatGPT', exePath: exe, launchMode: 'auto' } as const;

afterEach(() => {
  vi.restoreAllMocks();
  vi.resetAllMocks();
});

describe('ChatGPT desktop launcher', () => {
  it('offers the registered Store app and ignores unrelated executables', async () => {
    vi.spyOn(fs, 'existsSync').mockReturnValue(true);
    vi.mocked(runPowerShell).mockResolvedValueOnce({ code: 0, stdout: exe + '\r\n', stderr: '' });
    expect(await detectCommonDesktopApps()).toContainEqual({
      id: 'chatgpt', name: 'ChatGPT', category: 'chat', suggestedMode: 'chromiumArgs', exePath: exe,
    });
    vi.mocked(runPowerShell).mockResolvedValueOnce({ code: 0, stdout: 'C:\\Other\\ChatGPT.exe', stderr: '' });
    expect((await detectCommonDesktopApps()).map(a => a.exePath)).not.toContain('C:\\Other\\ChatGPT.exe');
  });

  it('refreshes stale versioned paths and passes the HTTP proxy and loopback bypass', async () => {
    const updated = exe.replace('1.2026.1.0', '1.2026.2.0');
    vi.spyOn(fs, 'existsSync').mockImplementation((file) => file === updated);
    vi.mocked(runPowerShell).mockResolvedValue({ code: 0, stdout: updated, stderr: '' });
    const child = Object.assign(new EventEmitter(), { unref: vi.fn() });
    vi.mocked(spawn).mockImplementation(() => {
      queueMicrotask(() => child.emit('spawn'));
      return child as unknown as ReturnType<typeof spawn>;
    });
    expect((await launchProxiedApp(profile, node)).ok).toBe(true);
    expect(spawn).toHaveBeenCalledWith(updated, expect.arrayContaining([
      '--proxy-server=http://127.0.0.1:1080',
      '--proxy-bypass-list=localhost;127.0.0.1;[::1];<local>',
    ]), expect.objectContaining({
      env: expect.objectContaining({ HTTPS_PROXY: 'http://127.0.0.1:1080' }),
    }));
    expect(child.unref).toHaveBeenCalled();
  });

  it('reports Windows launch errors instead of reporting success before spawn', async () => {
    vi.spyOn(fs, 'existsSync').mockReturnValue(true);
    const child = new EventEmitter();
    vi.mocked(spawn).mockImplementation(() => {
      queueMicrotask(() => child.emit('error', new Error('EACCES')));
      return child as unknown as ReturnType<typeof spawn>;
    });
    expect(await launchProxiedApp(profile, node)).toMatchObject({ ok: false, message: expect.stringContaining('EACCES') });
  });
});
