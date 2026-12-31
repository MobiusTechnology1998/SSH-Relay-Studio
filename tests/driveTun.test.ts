import { describe, expect, it } from 'vitest';
import {
  BUILTIN_PROCESS_TUN_PRESETS, buildSingBoxTunConfig, createRuleFromPreset, getDefaultProcessTunPrefs,
} from '../src/shared/singBoxConfig';

const node = { mode: 'socks5', engine: 'hysteria2', localPort: 1080 } as const;
const preset = (id: string) => createRuleFromPreset(BUILTIN_PROCESS_TUN_PRESETS.find(p => p.id === id)!);
const hosts = [
  'drive.google.com', 'accounts.google.com', 'docs.google.com',
  'drive.googleapis.com', 'drive.usercontent.google.com', 'drive.googleusercontent.com',
];

describe('Google Drive in the desktop browser and Chrome', () => {
  it.each([['chatgpt', 'ChatGPT.exe'], ['chrome', 'chrome.exe']])(
    'restores exact TLS and QUIC names only inside the %s app matcher', (id, exe) => {
      const prefs = { ...getDefaultProcessTunPrefs(), rules: [preset(id), preset('edge')] };
      const cfg = JSON.parse(buildSingBoxTunConfig(node, prefs, { childrenFile: 'children.json' }).configJson);
      const routes: Record<string, any>[] = cfg.route.rules;
      for (const host of hosts) {
        const overrides = routes.filter(r => r.override_address === host);
        expect(overrides).toHaveLength(1);
        const [rule] = overrides;
        expect(rule).toMatchObject({ type: 'logical', mode: 'and', action: 'route', outbound: id + '-relay' });
        const [app, criteria] = rule.rules;
        expect(app.rules).toContainEqual({ process_name: [exe] });
        expect(criteria).toEqual({ port: 443, protocol: ['tls', 'quic'], domain: [host] });
        expect(routes.slice(0, routes.indexOf(rule))).toContainEqual(expect.objectContaining({
          action: 'sniff', rules: [app, { port: 443 }],
        }));
        expect(routes.indexOf(rule)).toBeLessThan(routes.findIndex(r => r.outbound === id + '-relay' && !r.override_address));
      }
      expect(cfg.route.final).toBe('direct');
      const shared = { process_name: ['svchost.exe', 'System'], domain: hosts };
      expect(cfg.dns.rules).toContainEqual({ ...shared, action: 'route', server: 'dns-remote' });
      expect(cfg.dns.rules).toContainEqual({ ...shared, query_type: ['AAAA'], action: 'predefined', rcode: 'NOERROR' });
    }
  );

  it('keeps dual stack DNS and SSH fallback, without duplicating shared login queries', () => {
    const prefs = { ...getDefaultProcessTunPrefs(), dnsStrategy: 'prefer_ipv6' as const,
      rules: ['chatgpt', 'chrome', 'antigravity'].map(preset) };
    const cfg = JSON.parse(buildSingBoxTunConfig(node, prefs, { fallbackActive: true }).configJson);
    const shared = cfg.dns.rules.filter((r: { domain?: string[] }) => r.domain?.includes('accounts.google.com'));
    expect(shared).toHaveLength(1);
    expect(shared[0].server).toBe('dns-remote');
    expect(shared[0].domain).toContain('cloudcode-pa.googleapis.com');
    expect(shared[0].domain).toEqual([...new Set(shared[0].domain)]);
    const routes: Record<string, any>[] = cfg.route.rules;
    const overrides = routes.filter(r => r.override_address === 'drive.google.com');
    expect(overrides.map(r => r.outbound)).toEqual(['chatgpt-relay', 'chrome-relay']);
    const reject = routes.findIndex(r => r.action === 'reject' && r.network === 'udp');
    expect(reject).toBeGreaterThan(-1);
    expect(reject).toBeLessThan(routes.indexOf(overrides[0]));
  });

  it('leaves other apps and global capture unchanged when Drive rules are inactive', () => {
    const prefs = { ...getDefaultProcessTunPrefs(), rules: [
      preset('edge'), preset('codex'), { ...preset('chrome'), enabled: false },
    ] };
    expect(buildSingBoxTunConfig(node, prefs).configJson).not.toContain('drive.google.com');
    expect(buildSingBoxTunConfig(node, { ...prefs, scope: 'system', rules: [preset('chatgpt')] }).configJson)
      .not.toContain('drive.google.com');
  });
});
