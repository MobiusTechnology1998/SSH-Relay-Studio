import { describe, expect, it } from 'vitest';
import { createAppRouteTrace } from '../src/main/clientA/appRouteTrace';
import {
  buildSingBoxTunConfig, BUILTIN_PROCESS_TUN_PRESETS,
  createRuleFromPreset, getDefaultProcessTunPrefs,
} from '../src/shared/singBoxConfig';

const node = { mode: 'socks5', localPort: 1080, engine: 'hysteria2' } as const;
const preset = (id: string) => createRuleFromPreset(BUILTIN_PROCESS_TUN_PRESETS.find(p => p.id === id)!);

describe('Edge split TUN', () => {
  it('supports existing process rules and keeps WebView2 separate', () => {
    const edge = { id: 'user', name: 'My Edge', enabled: true, processNames: ['MSEdge.exe'], directoryPaths: [], pathRegexes: [] };
    const built = buildSingBoxTunConfig(node, { ...getDefaultProcessTunPrefs(), rules: [edge, preset('chatgpt')] });
    expect(built.edgeRouting).toBe(true);
    const cfg = JSON.parse(built.configJson);
    expect(cfg.route.final).toBe('direct');
    expect(cfg.outbounds).toContainEqual({ ...cfg.outbounds[1], tag: 'edge-relay' });
    for (const tag of ['edge-relay', 'chatgpt-relay']) {
      const route = cfg.route.rules.find((r: Record<string, unknown>) => r.outbound === tag && r.override_address === 'chatgpt.com');
      expect(route.mode).toBe('and');
      const [match, site] = route.rules;
      expect(match.rules[0].process_name).toEqual([tag === 'edge-relay' ? 'MSEdge.exe' : 'ChatGPT.exe']);
      expect(site).toMatchObject({ domain: ['chatgpt.com'], port: 443 });
      if (tag === 'edge-relay') {
        const re = new RegExp(match.rules[1].process_path_regex[0].slice(4), 'i');
        expect(re.test('C:\\Edge\\Application\\msedge.exe')).toBe(true);
        expect(re.test('C:\\WebView2\\msedgewebview2.exe')).toBe(false);
      }
    }
  });

  it('only activates for enabled Edge, preserving direct and SSH fallback policy', () => {
    const edge = preset('edge');
    const prefs = { ...getDefaultProcessTunPrefs(), rules: [edge, preset('cursor')] };
    const built = buildSingBoxTunConfig(node, prefs, { fallbackActive: true });
    const cfg = JSON.parse(built.configJson);
    expect(cfg.outbounds[2]).toMatchObject({ network: 'tcp', tag: 'edge-relay' });
    expect(built.chatGptRouting).toBe(false);
    edge.enabled = false;
    expect(buildSingBoxTunConfig(node, prefs).configJson).not.toContain('edge-relay');
    edge.enabled = true;
    edge.processNames = ['msedgewebview2.exe'];
    expect(buildSingBoxTunConfig(node, prefs).edgeRouting).toBe(false);
  });

  it('keeps concurrent browser and desktop connections distinct', () => {
    const trace = createAppRouteTrace({ edgeRouting: true });
    const line = 'INFO [81 1ms] outbound/socks[edge-relay]: outbound connection to chatgpt.com:443';
    expect(createAppRouteTrace()(line)).toBeUndefined();
    expect(trace(line)?.app).toBe('Edge');
    expect(trace(line.replace('edge-relay', 'chatgpt-relay'))?.app).toBe('ChatGPT');
    trace('INFO [7 0ms] router: found process path: C:\\Edge\\msedge.exe, user: test');
    expect(trace('INFO [9 2ms] outbound/direct[direct]: outbound connection to 203.0.113.4:443')).toBeUndefined();
    expect(trace('INFO [7 2ms] outbound/direct[direct]: outbound connection to 203.0.113.4:443'))
      .toEqual({ app: 'Edge', direct: true, target: '203.0.113.4:443' });
  });
});
