import { describe, expect, it, vi } from 'vitest';
import { runPowerShell } from '../src/main/platform/shell';
import { checkRelayRoute } from '../src/main/clientA/relayRoute';
import { parseHysteriaLogLine } from '../src/shared/hysteriaLogParser';

vi.mock('../src/main/platform/shell', () => ({ runPowerShell: vi.fn() }));

describe('TUN relay route diagnostics', () => {
  it.each([
    ['Ethernet', 0, false],
    ['SSH-RELAY-TUN', 0, true],
    ['', 0, true],
    ['Ethernet', 1, true],
  ] as const)('reports interface %s (exit %i)', async (stdout, code, warning) => {
    vi.mocked(runPowerShell).mockResolvedValueOnce({ code, stdout, stderr: '' });
    const result = await checkRelayRoute('203.0.113.15/32', 'ssh-relay-tun');
    expect(result.warning).toBe(warning);
    expect(runPowerShell).toHaveBeenLastCalledWith(
      expect.stringContaining("Find-NetRoute -RemoteIPAddress '203.0.113.15'"), 8000
    );
  });

  it('does not execute a route lookup for unvalidated input', async () => {
    vi.clearAllMocks();
    expect((await checkRelayRoute("bad'host/32", 'test')).warning).toBe(true);
    expect(runPowerShell).not.toHaveBeenCalled();
  });

  it('retains the requested hostname when dialing the resolved IP fails', () => {
    const parsed = parseHysteriaLogLine(
      '2026-12-30T21:08:27+08:00 WARN SOCKS5 TCP error {"reqAddr":"chatgpt.com:443","error":"dial tcp4 203.0.113.25:443: i/o timeout"}',
      'client'
    );
    expect(parsed?.message).toContain('chatgpt.com:443: dial tcp4 203.0.113.25:443');
  });
});
