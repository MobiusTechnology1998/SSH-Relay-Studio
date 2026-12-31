import { describe, expect, it } from 'vitest';
import {
  buildSingBoxTunConfig,
  collectEffectiveProcessMatchers,
  DEFAULT_PROCESS_TUN_INTERFACE,
  diagnoseSingBoxError,
  directoryPathToSingBoxRegex,
  getDefaultProcessTunPrefs,
  normalizeProcessName,
  parseSingBoxVersion,
  PROTECTED_RELAY_PROCESS_NAMES,
} from '../src/shared/singBoxConfig';
import type { ProcessTunPrefs } from '../src/shared/types';

describe('singBoxConfig', () => {
  it.each([
    ['203.0.113.8', false, '203.0.113.8/32'],
    ['203.0.113.8', true, '203.0.113.8/32'],
    ['[2001:db8::4]', true, '2001:db8::4/128'],
    ['2001:db8::4', false, null],
    ['example.org', false, null],
    ['203.0.113.8/8', false, null],
    ['999.0.0.1', false, null],
  ] as const)('excludes only the literal relay address %s (dual stack %s)', (host, dualStack, expected) => {
    const prefs = getDefaultProcessTunPrefs();
    if (dualStack) prefs.dnsStrategy = 'prefer_ipv6';
    const node = { mode: 'socks5', localPort: 1080, engine: 'hysteria2' } as const;
    const baseline = JSON.parse(buildSingBoxTunConfig(node, prefs).configJson);
    const built = buildSingBoxTunConfig({ ...node, host }, prefs);
    expect(built.relayExclusion).toBe(expected);
    if (expected) baseline.inbounds[0].route_exclude_address.push(expected);
    expect(built.configObj).toEqual(baseline);
  });

  it('normalizes process names and strips accidental paths or quotes', () => {
    expect(normalizeProcessName(' "C:\\Users\\a\\Antigravity.exe" ')).toBe('Antigravity.exe');
    expect(normalizeProcessName('gdrive.exe')).toBe('gdrive.exe');
    expect(normalizeProcessName('   ')).toBe('');
  });

  it('converts Windows directory paths and folder fragments into Go RE2 regexes', () => {
    const abs = directoryPathToSingBoxRegex('C:\\Users\\Alice\\AppData\\Local\\Programs\\Antigravity\\');
    expect(abs).toBe('(?i)^C:\\\\Users\\\\Alice\\\\AppData\\\\Local\\\\Programs\\\\Antigravity\\\\');

    const withSpecialChars = directoryPathToSingBoxRegex('C:\\Program Files (x86)\\My.App');
    expect(withSpecialChars).toBe('(?i)^C:\\\\Program Files \\(x86\\)\\\\My\\.App\\\\');

    const fragment = directoryPathToSingBoxRegex('.gemini');
    expect(fragment).toBe('(?i)\\\\\\.gemini\\\\');

    // Verify the generated regexes actually compile and match realistic Windows paths
    const jsRe = new RegExp(abs.replace(/^\(\?i\)/, ''), 'i');
    expect(jsRe.test('c:\\users\\alice\\appdata\\local\\programs\\antigravity\\Antigravity.exe')).toBe(true);
    expect(jsRe.test('c:\\users\\alice\\appdata\\local\\programs\\antigravity-other\\foo.exe')).toBe(false);
  });

  it('aggregates enabled rules, ignores disabled rules, and strips protected relay binaries', () => {
    const prefs: ProcessTunPrefs = {
      dnsStrategy: 'prefer_ipv4',
      blockQuicOnSsh: true,
      remoteDnsServer: '1.1.1.1',
      rules: [
        {
          id: 'r1',
          name: 'Antigravity',
          enabled: true,
          processNames: ['Antigravity.exe', 'ssh.exe', 'sing-box.exe', 'gdrive.exe', 'antigravity.exe'],
          directoryPaths: ['C:\\Apps\\MyTool'],
          pathRegexes: ['(?i)\\\\\\.gemini\\\\'],
        },
        {
          id: 'r2',
          name: 'Disabled App',
          enabled: false,
          processNames: ['Telegram.exe'],
          directoryPaths: ['C:\\Apps\\Telegram'],
          pathRegexes: [],
        },
      ],
    };

    const matchers = collectEffectiveProcessMatchers(prefs.rules);
    expect(matchers.activeRuleCount).toBe(1);
    expect(matchers.processNames).toEqual(['Antigravity.exe', 'gdrive.exe']);
    expect(matchers.processNames).not.toContain('ssh.exe');
    expect(matchers.processNames).not.toContain('sing-box.exe');
    expect(matchers.pathRegexes).toEqual([
      '(?i)^C:\\\\Apps\\\\MyTool\\\\',
      '(?i)\\\\\\.gemini\\\\',
    ]);
  });

  it('builds a valid sing-box 1.12+ IPv4-only split-TUN config by default for OpenSSH SOCKS5 mode', () => {
    const prefs = getDefaultProcessTunPrefs();
    const built = buildSingBoxTunConfig(
      { mode: 'socks5', localPort: 1080, engine: 'openssh' },
      prefs
    );

    expect(built.interfaceName).toBe(DEFAULT_PROCESS_TUN_INTERFACE);
    expect(built.activeRuleCount).toBe(1);
    expect(built.matchedProcessNames).toContain('Antigravity.exe');
    expect(built.matchedProcessNames).not.toContain('gdrive.exe');

    const cfg = built.configObj as {
      dns: {
        servers: Array<Record<string, unknown>>;
        rules: Array<Record<string, unknown>>;
        final: string;
        strategy: string;
      };
      inbounds: Array<Record<string, unknown>>;
      outbounds: Array<Record<string, unknown>>;
      route: {
        auto_detect_interface: boolean;
        final: string;
        rules: Array<Record<string, unknown>>;
      };
    };

    // TUN inbound defaults to IPv4-only to avoid synthetic ::/0 IPv6 blackhole on Windows
    expect(cfg.inbounds[0].type).toBe('tun');
    expect(cfg.inbounds[0].address).toEqual(['172.19.0.1/30']);
    expect(cfg.inbounds[0].mtu).toBe(1400);
    expect(cfg.inbounds[0].auto_route).toBe(true);
    expect(cfg.inbounds[0].strict_route).toBe(false);
    expect(cfg.inbounds[0].route_exclude_address).toContain('127.0.0.0/8');
    expect(cfg.inbounds[0].route_exclude_address).toContain('192.168.0.0/16');
    expect(cfg.inbounds[0].route_exclude_address).not.toContain('::1/128');

    // Outbound points to local SOCKS5 relay with TCP-only in OpenSSH mode
    const relayOut = cfg.outbounds.find((o) => o.tag === 'relay-proxy');
    expect(relayOut).toEqual({
      type: 'socks',
      tag: 'relay-proxy',
      server: '127.0.0.1',
      server_port: 1080,
      version: '5',
      network: 'tcp',
    });

    // DNS uses local final, answers AAAA with empty NOERROR for matched apps (no IPv6 leak),
    // and routes matched apps' queries over TCP via relay-proxy
    expect(cfg.dns.final).toBe('dns-local');
    expect(cfg.dns.servers).toContainEqual({
      type: 'tcp',
      tag: 'dns-remote',
      server: '1.1.1.1',
      server_port: 53,
      detour: 'relay-proxy',
    });
    expect(cfg.dns.rules.length).toBe(7);
    expect(cfg.dns.rules[1]).toMatchObject({
      query_type: ['AAAA'],
      action: 'predefined',
      rcode: 'NOERROR',
    });
    expect(cfg.dns.rules[2]).toMatchObject({
      query_type: ['AAAA'],
      action: 'predefined',
      rcode: 'NOERROR',
    });
    expect(cfg.dns.rules[3]).toMatchObject({
      action: 'route',
      server: 'dns-remote',
    });

    // Only the selected application may trigger TLS sniffing.
    expect(cfg.route.auto_detect_interface).toBe(true);
    expect(cfg.route.final).toBe('direct');
    expect(cfg.route.rules.filter(r => r.action === 'sniff')).toEqual([expect.objectContaining({type: 'logical', mode: 'and'})]);
    expect(cfg.route.rules[0]).toEqual({ port: 53, action: 'hijack-dns' });
    expect(cfg.route.rules[1]).toEqual({ ip_is_private: true, action: 'route', outbound: 'direct' });
    expect(cfg.route.rules[2]).toEqual({
      process_name: [...PROTECTED_RELAY_PROCESS_NAMES],
      action: 'route',
      outbound: 'direct',
    });

    // Rejects UDP/443 (QUIC) for matched processes in OpenSSH mode
    expect(
      cfg.route.rules.some((r) => r.network === 'udp' && r.port === 443 && r.action === 'reject')
    ).toBe(true);
  });

  it('enables dual-stack IPv6 TUN only when dnsStrategy is explicitly set to prefer_ipv6', () => {
    const prefs: ProcessTunPrefs = {
      ...getDefaultProcessTunPrefs(),
      dnsStrategy: 'prefer_ipv6',
    };
    const built = buildSingBoxTunConfig(
      { mode: 'socks5', localPort: 1080, engine: 'openssh' },
      prefs
    );
    const cfg = built.configObj as {
      dns: { rules: Array<Record<string, unknown>> };
      inbounds: Array<Record<string, unknown>>;
    };

    expect(cfg.inbounds[0].address).toEqual(['172.19.0.1/30', 'fdfe:dcba:9876::1/126']);
    expect(cfg.inbounds[0].route_exclude_address).toContain('::1/128');
    expect(cfg.inbounds[0].route_exclude_address).toContain('fc00::/7');
    expect(cfg.dns.rules.slice(1).some((r) => r.action === 'predefined')).toBe(false);
    expect(cfg.dns.rules.length).toBe(4);
  });

  it.each(['selected', 'system'] as const)('short-circuits only the binary DNS-SD PTR in %s mode', scope => {
    const cfg = JSON.parse(buildSingBoxTunConfig(
      { mode: 'socks5', localPort: 1080, engine: 'hysteria2' },
      { ...getDefaultProcessTunPrefs(), scope }
    ).configJson);
    const rule = cfg.dns.rules[0];
    expect(rule).toMatchObject({ query_type: ['PTR'], action: 'predefined', rcode: 'NOERROR' });
    const matches = new RegExp(rule.domain_regex[0].replace(/^\(\?i\)/, ''), 'i');
    expect(matches.test('lb._dns-sd._udp.\\192\\001.')).toBe(true);
    expect(matches.test('LB._dns-sd._udp.\\192\\001')).toBe(true);
    expect(matches.test('lb._dns-sd._udp.local.')).toBe(false);
    expect(matches.test('lb._dns-sd._udp.example.org')).toBe(false);
    expect(matches.test('4.3.2.1.in-addr.arpa')).toBe(false);
  });

  it('allows native UDP/QUIC when using Hysteria 2 engine and uses HTTP outbound in localForward mode', () => {
    const prefs = getDefaultProcessTunPrefs();
    const quicBuilt = buildSingBoxTunConfig(
      { mode: 'socks5', localPort: 1080, engine: 'hysteria2' },
      prefs,
      { fallbackActive: false }
    );
    const quicCfg = quicBuilt.configObj as {
      outbounds: Array<Record<string, unknown>>;
      route: { rules: Array<Record<string, unknown>> };
    };
    const quicRelay = quicCfg.outbounds.find((o) => o.tag === 'relay-proxy');
    expect(quicRelay?.network).toBeUndefined();
    expect(quicCfg.route.rules.some((r) => r.action === 'reject')).toBe(false);

    const localFwdBuilt = buildSingBoxTunConfig(
      { mode: 'localForward', localPort: 7890, engine: 'openssh' },
      prefs
    );
    const localFwdCfg = localFwdBuilt.configObj as {
      outbounds: Array<Record<string, unknown>>;
    };
    expect(localFwdCfg.outbounds.find((o) => o.tag === 'relay-proxy')).toEqual({
      type: 'http',
      tag: 'relay-proxy',
      server: '127.0.0.1',
      server_port: 7890,
    });
  });

  it('throws when no enabled rules match any process or path', () => {
    const emptyPrefs: ProcessTunPrefs = {
      rules: [
        {
          id: 'r1',
          name: 'Off',
          enabled: false,
          processNames: ['Antigravity.exe'],
          directoryPaths: [],
          pathRegexes: [],
        },
      ],
      dnsStrategy: 'prefer_ipv4',
      blockQuicOnSsh: true,
      remoteDnsServer: '1.1.1.1',
    };
    expect(() =>
      buildSingBoxTunConfig({ mode: 'socks5', localPort: 1080, engine: 'openssh' }, emptyPrefs)
    ).toThrow(/至少启用一条/);
  });

  it('parses sing-box version and diagnoses common Windows TUN startup errors', () => {
    expect(parseSingBoxVersion('sing-box version 1.14.6\nEnvironment: go1.26 windows/amd64')).toBe(
      '1.14.6'
    );
    expect(diagnoseSingBoxError('FATAL failed to create adapter: Access is denied.')).toContain(
      '管理员权限'
    );
    expect(diagnoseSingBoxError('FATAL decode config: unknown field foo')).toContain('版本过旧');
  });
});
