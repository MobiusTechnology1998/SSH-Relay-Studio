import { describe, expect, it, vi } from 'vitest';
import { relatedApps, discoverRelatedApps } from '../src/main/clientA/relatedApps';
import { runPowerShell } from '../src/main/platform/shell';
import { createAppRouteTrace } from '../src/main/clientA/appRouteTrace';
import {
  buildSingBoxTunConfig, BUILTIN_PROCESS_TUN_PRESETS, createRuleFromPreset, getDefaultProcessTunPrefs, relatedAppRule,
} from '../src/shared/singBoxConfig';

vi.mock('../src/main/platform/shell', () => ({ runPowerShell: vi.fn() }));
const row = (id: number, parent: number, file: string, listener = false, born = id) =>
  ({ id, parent, path: 'C:\\Apps (user)\\a+b\\' + file, born: String(born), listener });
const main = row(1, 0, 'ChatGPT.exe');
const helper = row(2, 1, 'codex.exe', true);
const preset = (id: string) => createRuleFromPreset(BUILTIN_PROCESS_TUN_PRESETS.find(p => p.id === id)!);
const node = { mode: 'socks5', localPort: 1080, engine: 'hysteria2' } as const;

describe('ChatGPT related programs', () => {
  it('finds live descendants, merges paths, and distinguishes listener-only candidates', () => {
    const results = relatedApps([main, helper, row(3, 2, 'unseen.exe'), row(4, 1, 'CODEX.exe'),
      row(5, 88, 'other\\codex.exe', true), row(6, 88, 'unknown.exe', true), row(7, 88, 'editor\\codex.exe')]);
    expect(results.map(({name, listener, descendant}) => [name, listener, descendant])).toEqual([
      ['codex.exe', true, true], ['codex.exe', true, false], ['unseen.exe', false, true],
    ]);
  });

  it('avoids recycled PIDs, cycles, shared browsers, system and relay processes', () => {
    expect(relatedApps([main, row(2, 1, 'stale.exe', false, 0), row(3, 4, 'one.exe', false, 10),
      row(4, 3, 'two.exe', false, 10), row(5, 1, 'msedge.exe'), row(6, 5, 'not-a-helper.exe'),
      row(7, 1, 'sing-box.exe'), row(8, 1, 'msedgewebview2.exe'), row(9, 1, 'python.exe'),
      { ...row(10, 1, 'x.exe'), path: 'C:\\Windows\\System32\\other.exe' }])).toEqual([]);
  });

  it('returns only selected metadata from a single user-initiated snapshot', async () => {
    vi.mocked(runPowerShell).mockResolvedValueOnce({ code: 0, stdout: JSON.stringify([main, helper]), stderr: '' });
    const res = await discoverRelatedApps();
    expect(res.data).toEqual([{ name: 'codex.exe', path: helper.path, listener: true, descendant: true }]);
    const [script] = vi.mocked(runPowerShell).mock.calls[0];
    expect(script).toContain('SessionId = $session');
    expect(script).not.toMatch(/CommandLine|Invoke-WebRequest|Start-Process/);
    vi.mocked(runPowerShell).mockResolvedValueOnce({ code: 1, stdout: '', stderr: 'private details' });
    expect((await discoverRelatedApps()).message).not.toContain('private details');
  });

  it('matches only the selected file and applies the same scope to DNS and routing', () => {
    const rule = relatedAppRule(relatedApps([main, helper])[0]);
    const prefs = { ...getDefaultProcessTunPrefs(), rules: [preset('chatgpt'), preset('edge'), rule] };
    const built = buildSingBoxTunConfig(node, prefs);
    expect(built.codexRouting).toBe(true);
    expect(built.matchedProcessNames).not.toContain('codex.exe');
    const cfg = JSON.parse(built.configJson);
    const auth = cfg.route.rules.find((r: Record<string, unknown>) => r.outbound === 'codex-relay' && r.override_address === 'auth.openai.com');
    expect(auth.rules[0].rules).toEqual([{process_path_regex: rule.pathRegexes}]);
    const re = new RegExp(rule.pathRegexes[0].slice(4), 'i');
    expect(re.test(helper.path.toUpperCase())).toBe(true);
    for (const other of [helper.path + '.tmp', helper.path.replace('a+b','aaab'), 'C:\\Editor\\codex.exe']) {
      expect(re.test(other)).toBe(false);
    }
    expect(cfg.dns.rules.some((r: {process_path_regex?: string[]}) => r.process_path_regex?.includes(rule.pathRegexes[0]))).toBe(true);
    expect(cfg.route.final).toBe('direct');
    expect(cfg.route.rules[1]).toMatchObject({ ip_is_private: true, outbound: 'direct' });
    rule.enabled = false;
    expect(buildSingBoxTunConfig(node, prefs).configJson).toEqual(
      buildSingBoxTunConfig(node, { ...prefs, rules: prefs.rules.slice(0, 2) }).configJson);
  });

  it('keeps the broad name preset opt-in, including on SSH fallback', () => {
    const prefs = { ...getDefaultProcessTunPrefs(), rules: [preset('chatgpt')] };
    expect(buildSingBoxTunConfig(node, prefs).configJson).not.toContain('codex');
    const rule = preset('codex');
    rule.processNames = ['Codex.EXE'];
    prefs.rules.push(rule);
    const cfg = JSON.parse(buildSingBoxTunConfig(node, prefs, {fallbackActive: true}).configJson);
    expect(cfg.outbounds).toContainEqual({ ...cfg.outbounds[1], network: 'tcp', tag: 'codex-relay' });
    const targets = cfg.route.rules.filter((r: Record<string, unknown>) => r.override_address === 'auth.openai.com');
    expect(targets.map((r: {outbound: string}) => r.outbound)).toEqual(['codex-relay','chatgpt-relay']);
    expect(targets[0].rules[0].rules[0].process_name).toEqual(['Codex.EXE']);
  });

  it('reports tagged connections before a login check, without labeling other paths', () => {
    const trace = createAppRouteTrace({ codexRouting: true });
    const line = 'INFO [3 2ms] outbound/socks[codex-relay]: outbound connection to auth.openai.com:443';
    expect(trace(line)).toEqual({app:'Codex',direct:false,target:'auth.openai.com:443'});
    expect(createAppRouteTrace()(line)).toBeUndefined();
    trace('INFO [4 0ms] router: found process path: C:\\Other\\codex.exe');
    expect(trace('INFO [4 1ms] outbound/direct[direct]: outbound connection to 203.0.113.1:443')).toBeUndefined();
  });
});
