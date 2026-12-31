import { describe, expect, it } from 'vitest';
import { createAppRouteTrace } from '../src/main/clientA/appRouteTrace';
import {
  BUILTIN_PROCESS_TUN_PRESETS, buildSingBoxTunConfig, createRuleFromPreset, getDefaultProcessTunPrefs,
} from '../src/shared/singBoxConfig';

const preset = BUILTIN_PROCESS_TUN_PRESETS.find(p => p.id === 'chatgpt')!;
const node = { mode: 'socks5', localPort: 1080, engine: 'hysteria2' } as const;

describe('ChatGPT desktop TUN', () => {
  it('matches Store updates but not shared WebView or unrelated Store executables', () => {
    const pattern = new RegExp(preset.pathRegexes[0].slice(4), 'i');
    expect(pattern.test('D:\\WindowsApps\\OpenAI.ChatGPT-Desktop_1.2.3.0_x64__2p2nqsd0c76g0\\app\\helper.exe')).toBe(true);
    expect(pattern.test('D:\\WindowsApps\\Other_1.0.0_x64__example\\app\\helper.exe')).toBe(false);
    expect(pattern.test('C:\\EdgeWebView\\msedgewebview2.exe')).toBe(false);
  });

  it('also supports existing custom rules without installing a duplicate preset', () => {
    const prefs = getDefaultProcessTunPrefs();
    prefs.rules.push({ id: 'custom', enabled: true, name: 'my app', processNames: ['chatgpt.exe'], directoryPaths: [], pathRegexes: [] });
    const built = buildSingBoxTunConfig(node, prefs);
    const cfg = JSON.parse(built.configJson);
    expect(built.chatGptRouting).toBe(true);
    expect(cfg.route.final).toBe('direct');
    expect(cfg.outbounds[2]).toEqual({ ...cfg.outbounds[1], tag: 'chatgpt-relay' });
    const rules: Record<string, any>[] = cfg.route.rules;
    expect(rules[2].outbound).toBe('direct');
    const sniff = rules.findIndex(r => r.action === 'sniff');
    expect(sniff).toBeGreaterThan(2);
    expect(rules[sniff].rules[0].rules[0]).toEqual({ process_name: ['chatgpt.exe'] });
    const targets = rules.filter(r => r.override_address && r.outbound === 'chatgpt-relay');
    expect(targets.map(r => r.override_address)).toEqual(expect.arrayContaining(['chatgpt.com', 'auth.openai.com']));
    for (const r of targets) {
      expect(rules.indexOf(r)).toBeGreaterThan(sniff);
      expect(r).toMatchObject({ mode: 'and', outbound: 'chatgpt-relay', rules: [
        rules[sniff].rules[0], { port: 443, protocol: ['tls', 'quic'], domain: [r.override_address] },
      ] });
    }
    expect(cfg.dns.rules).toContainEqual(expect.objectContaining({
      process_name: ['svchost.exe', 'System'], domain_suffix: expect.arrayContaining(['chatgpt.com']), server: 'dns-remote',
    }));
  });

  it('leaves inactive rules, unrelated apps and the ordinary proxy untouched', () => {
    const prefs = getDefaultProcessTunPrefs();
    const baseline = buildSingBoxTunConfig(node, prefs);
    prefs.rules.push(createRuleFromPreset(preset, false));
    expect(buildSingBoxTunConfig(node, prefs)).toEqual(baseline);
    expect(baseline.chatGptRouting).toBe(false);
    expect(baseline.configJson).not.toMatch(/chatgpt-relay|openai|chatgpt\.com/);
  });

  it('preserves SSH fallback guards ahead of TLS routing', () => {
    const prefs = { ...getDefaultProcessTunPrefs(), rules: [createRuleFromPreset(preset)] };
    const cfg = JSON.parse(buildSingBoxTunConfig(node, prefs, { fallbackActive: true }).configJson);
    expect(cfg.outbounds[2].network).toBe('tcp');
    const actions = cfg.route.rules.map((r: {action: string}) => r.action);
    expect(actions.lastIndexOf('reject')).toBeGreaterThan(0);
    expect(actions.lastIndexOf('reject')).toBeLessThan(actions.indexOf('sniff'));
  });

  it('attributes only tagged attempts or matching process IDs and limits repeats', () => {
    const trace = createAppRouteTrace();
    const line = 'INFO [3449711742 2ms] outbound/socks[chatgpt-relay]: outbound connection to chatgpt.com:443';
    expect(trace(line, 0)).toEqual({ app: 'ChatGPT', direct: false, target: 'chatgpt.com:443' });
    expect(trace(line, 5000)).toBeUndefined();
    expect(trace(line, 16000)).toBeDefined();
    trace('INFO [9 0ms] router: found process path: C:\\User\\app\\ChatGPT.exe, user: test', 0);
    expect(trace('INFO [8 1ms] outbound/direct[direct]: outbound connection to 203.0.113.88:443', 1)).toBeUndefined();
    expect(trace('INFO [9 1ms] outbound/direct[direct]: outbound connection to 203.0.113.88:443', 1))
      .toEqual({ app: 'ChatGPT', direct: true, target: '203.0.113.88:443' });
    expect(trace('ERROR [1 5s] connection: dial error using outbound/socks[chatgpt-relay]')).toBeUndefined();
  });
});
