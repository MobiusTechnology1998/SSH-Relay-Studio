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

  it('builds a valid sing-box 1.12+ split-TUN config for OpenSSH SOCKS5 mode', () => {
    const prefs = getDefaultProcessTunPrefs();
    const built = buildSingBoxTunConfig(
      { mode: 'socks5', localPort: 1080, engine: 'openssh' },
      prefs
    );

    expect(built.interfaceName).toBe(DEFAULT_PROCESS_TUN_INTERFACE);
    expect(built.activeRuleCount).toBe(1);
    expect(built.matchedProcessNames).toContain('Antigravity.exe');
    expect(built.matchedProcessNames).toContain('gdrive.exe');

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

    // TUN inbound excludes private/loopback and uses non-strict routing
    expect(cfg.inbounds[0].type).toBe('tun');
    expect(cfg.inbounds[0].auto_route).toBe(true);
    expect(cfg.inbounds[0].strict_route).toBe(false);
    expect(cfg.inbounds[0].route_exclude_address).toContain('127.0.0.0/8');
    expect(cfg.inbounds[0].route_exclude_address).toContain('192.168.0.0/16');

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

    // DNS uses local final, TCP remote DNS over relay-proxy for matched processes
    expect(cfg.dns.final).toBe('dns-local');
    expect(cfg.dns.servers).toContainEqual({
      type: 'tcp',
      tag: 'dns-remote',
      server: '1.1.1.1',
      server_port: 53,
      detour: 'relay-proxy',
    });
    expect(cfg.dns.rules.length).toBe(2);

    // Route protects loopback, private IPs, and relay binaries; defaults to direct
    expect(cfg.route.auto_detect_interface).toBe(true);
    expect(cfg.route.final).toBe('direct');
    expect(cfg.route.rules[0]).toEqual({ action: 'sniff' });
    expect(cfg.route.rules[1]).toEqual({ protocol: 'dns', action: 'hijack-dns' });
    expect(cfg.route.rules[2]).toEqual({ ip_is_private: true, action: 'route', outbound: 'direct' });
    expect(cfg.route.rules[3]).toEqual({
      process_name: [...PROTECTED_RELAY_PROCESS_NAMES],
      action: 'route',
      outbound: 'direct',
    });

    // Rejects UDP/443 (QUIC) for matched processes in OpenSSH mode
    expect(
      cfg.route.rules.some((r) => r.network === 'udp' && r.port === 443 && r.action === 'reject')
    ).toBe(true);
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
