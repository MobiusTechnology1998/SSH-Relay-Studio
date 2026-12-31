import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { LoginProbe } from '../src/main/clientA/loginProbe';
import { createAppRouteTrace } from '../src/main/clientA/appRouteTrace';
import { runPowerShell } from '../src/main/platform/shell';

vi.mock('../src/main/platform/shell', () => ({ runPowerShell: vi.fn() }));
const exe = 'C:\\Users\\Alice\\ChatGPT\\codex.exe';
const pathLog = (path: string) => 'INFO [77 1ms] router: found process path: ' + path + ', user: Alice';
const direct = 'INFO [77 2ms] outbound/direct[direct]: outbound connection to 203.0.113.88:443';
const reply = (rows: unknown) => vi.mocked(runPowerShell).mockResolvedValueOnce({
  code: 0, stdout: JSON.stringify(rows), stderr: '',
});

describe('desktop login listener diagnostics', () => {
  beforeEach(() => { vi.useFakeTimers(); });
  afterEach(() => { vi.useRealTimers(); vi.clearAllMocks(); });

  it('checks only listener metadata and correlates a direct connection by executable path and connection ID', async () => {
    const probe = new LoginProbe();
    const trace = createAppRouteTrace({ edgeRouting: true, probe });
    reply([{ port: 1455, path: exe }]);
    const res = await probe.inspect();
    expect(res.ok).toBe(true);
    expect(res.message).toContain('1455 由 codex.exe');
    expect(res.message).not.toContain('Alice');
    const [script] = vi.mocked(runPowerShell).mock.calls[0];
    expect(script).toMatch(/-State Listen/);
    expect(script).toContain('@(1455,1457)');
    expect(script).not.toMatch(/CommandLine|WebRequest|Invoke-RestMethod/i);
    trace(pathLog('D:\\Other\\codex.exe'));
    expect(trace(direct)).toBeUndefined();
    trace(pathLog(exe.toLowerCase()));
    expect(trace(direct.replace('[77', '[88'))).toBeUndefined();
    expect(trace(direct)).toEqual({ app: '登录诊断', owner: 'codex.exe', direct: true, target: '203.0.113.88:443' });
    trace(pathLog(exe));
    vi.advanceTimersByTime(120001);
    expect(trace(direct, Date.now() - 120000)).toBeUndefined();
    trace(pathLog(exe));
    expect(trace(direct)).toBeUndefined();
  });

  it('identifies a Store helper on the fallback port and respects normal tags on expiry', async () => {
    const path = 'D:\\WindowsApps\\OpenAI.ChatGPT-Desktop_1.2.3.0_x64__2p2nqsd0c76g0\\app\\helper.exe';
    const probe = new LoginProbe();
    const trace = createAppRouteTrace({ probe });
    reply([{ port: 1457, path }]);
    expect((await probe.inspect()).message).toContain('1457 由 helper.exe 监听（ChatGPT 商店目录）');
    const proxied = 'INFO [77 3ms] outbound/socks[chatgpt-relay]: outbound connection to auth.openai.com:443';
    trace(pathLog(path));
    expect(trace(proxied)).toMatchObject({ app: '登录诊断', owner: 'helper.exe', direct: false });
    probe.clear();
    trace(pathLog(path));
    expect(trace(proxied)?.app).toBe('ChatGPT');
  });

  it('never labels unrelated listeners, stale sessions or unrecognized output', async () => {
    const probe = new LoginProbe();
    for (const data of [null, [], [{ port: 1455, path: 'C:\\Users\\Alice\\random.exe' }], [{ port: 4123, path: exe }]]) {
      reply(data);
      const result = await probe.inspect();
      expect(result.ok).toBe(false);
      expect(result.message).not.toMatch(/Alice|random.exe/);
    }
    reply([{ port: 1455, path: exe }]);
    const inspecting = probe.inspect();
    probe.clear();
    expect((await inspecting).ok).toBe(false);
    expect(probe.identify(exe)).toBeUndefined();
  });
});
