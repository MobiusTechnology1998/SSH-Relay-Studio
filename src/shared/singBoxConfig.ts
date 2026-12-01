import type {
  NodeProfile,
  ProcessTunPrefs,
  ProcessTunRule,
  TunnelEngineType,
} from './types';

export const DEFAULT_PROCESS_TUN_INTERFACE = 'ssh-relay-tun';
export const DEFAULT_REMOTE_DNS_SERVER = '1.1.1.1';
export const DEFAULT_PROCESS_TUN_MTU = 1400;

/**
 * Core relay infrastructure processes that MUST always bypass TUN (direct)
 * to make routing loops mathematically impossible even if misconfigured.
 */
export const PROTECTED_RELAY_PROCESS_NAMES = [
  'ssh.exe',
  'hysteria.exe',
  'sing-box.exe',
  'SSH Relay Studio.exe',
] as const;

const PROTECTED_LOWER_SET = new Set(
  PROTECTED_RELAY_PROCESS_NAMES.map((name) => name.toLowerCase())
);

export interface ProcessTunPreset {
  id: string;
  name: string;
  description: string;
  processNames: string[];
  directoryPaths: string[];
  pathRegexes: string[];
}

export const BUILTIN_PROCESS_TUN_PRESETS: ProcessTunPreset[] = [
  {
    id: 'antigravity',
    name: 'Antigravity（含插件与子进程）',
    description:
      '接管 Antigravity 主程序、语言服务、内置插件代理与 gdrive / gh 等全部子进程',
    processNames: [
      'Antigravity.exe',
      'language_server_windows_x64.exe',
      'agy.exe',
      'gdrive.exe',
      'gh.exe',
      'gdocs.exe',
      'gsheets.exe',
      'gslides.exe',
      'gcalendar.exe',
    ],
    directoryPaths: [],
    pathRegexes: ['(?i)\\\\Antigravity\\\\', '(?i)\\\\\\.gemini\\\\', '(?i)\\\\\\.antigravity\\\\'],
  },
  {
    id: 'cursor',
    name: 'Cursor（含 AI 后端与子进程）',
    description: '接管 Cursor 编辑器及其安装/扩展目录下的全部辅助进程',
    processNames: ['Cursor.exe'],
    directoryPaths: [],
    pathRegexes: ['(?i)\\\\cursor\\\\', '(?i)\\\\\\.cursor\\\\'],
  },
  {
    id: 'vscode',
    name: 'VS Code（含 Copilot / 扩展宿主）',
    description: '接管 VS Code 主进程及其安装目录下的语言服务与扩展进程',
    processNames: ['Code.exe', 'Code - Insiders.exe'],
    directoryPaths: [],
    pathRegexes: ['(?i)\\\\Microsoft VS Code\\\\'],
  },
  {
    id: 'windsurf',
    name: 'Windsurf（含 Codeium 语言服务）',
    description: '接管 Windsurf 主进程、language_server 与 .codeium 目录子进程',
    processNames: ['Windsurf.exe', 'language_server_windows_x64.exe'],
    directoryPaths: [],
    pathRegexes: ['(?i)\\\\Windsurf\\\\', '(?i)\\\\\\.codeium\\\\'],
  },
  {
    id: 'claude',
    name: 'Claude Desktop',
    description: '接管 Claude 桌面客户端及其目录内 MCP/辅助进程',
    processNames: ['claude.exe', 'Claude.exe'],
    directoryPaths: [],
    pathRegexes: ['(?i)\\\\AnthropicClaude\\\\'],
  },
  {
    id: 'telegram',
    name: 'Telegram Desktop',
    description: '接管 Telegram 桌面版客户端（免应用内单独配代理）',
    processNames: ['Telegram.exe'],
    directoryPaths: [],
    pathRegexes: ['(?i)\\\\Telegram Desktop\\\\'],
  },
  {
    id: 'discord',
    name: 'Discord',
    description: '接管 Discord 客户端及其更新器进程',
    processNames: ['Discord.exe'],
    directoryPaths: [],
    pathRegexes: ['(?i)\\\\Discord\\\\'],
  },
  {
    id: 'git-cli',
    name: 'Git / GitHub CLI / Curl',
    description: '接管常见命令行开发工具（git、gh、curl）的直连外网请求',
    processNames: ['git.exe', 'git-remote-https.exe', 'gh.exe', 'curl.exe'],
    directoryPaths: [],
    pathRegexes: [],
  },
];

export function createRuleFromPreset(preset: ProcessTunPreset, enabled = true): ProcessTunRule {
  return {
    id: `tun-rule-${preset.id}`,
    name: preset.name,
    enabled,
    processNames: [...preset.processNames],
    directoryPaths: [...preset.directoryPaths],
    pathRegexes: [...preset.pathRegexes],
    description: preset.description,
    presetId: preset.id,
  };
}

export function getDefaultProcessTunPrefs(): ProcessTunPrefs {
  const antigravityPreset = BUILTIN_PROCESS_TUN_PRESETS[0];
  return {
    rules: [createRuleFromPreset(antigravityPreset, true)],
    dnsStrategy: 'prefer_ipv4',
    blockQuicOnSsh: true,
    remoteDnsServer: DEFAULT_REMOTE_DNS_SERVER,
    customSingBoxPath: '',
  };
}

function escapeGoRe2(literal: string): string {
  return literal.replace(/[\\.+*?()|[\]{}^$]/g, '\\$&');
}

/**
 * Normalizes a user-entered executable name (stripping quotes and any accidental directory prefix).
 */
export function normalizeProcessName(raw: string): string {
  const trimmed = raw.trim().replace(/^["']|["']$/g, '');
  if (!trimmed) return '';
  const normalized = trimmed.replace(/\//g, '\\');
  const base = normalized.split('\\').pop() || '';
  return base.trim();
}

/**
 * Converts a Windows directory path (e.g. `C:\Users\Alice\AppData\Local\Programs\Antigravity`)
 * or folder fragment (e.g. `\MyApp\`) into a case-insensitive Go RE2 `process_path_regex`
 * compatible with sing-box on Windows.
 */
export function directoryPathToSingBoxRegex(rawDir: string): string {
  const cleaned = rawDir.trim().replace(/^["']|["']$/g, '').replace(/\//g, '\\');
  if (!cleaned) return '';

  const trimmedRight = cleaned.replace(/\\+$/, '');
  if (!trimmedRight) return '';

  const isAbsoluteDrive = /^[a-zA-Z]:/.test(trimmedRight);
  const isUnc = trimmedRight.startsWith('\\\\');

  if (isAbsoluteDrive || isUnc) {
    return `(?i)^${escapeGoRe2(trimmedRight)}\\\\`;
  }

  const trimmedBoth = trimmedRight.replace(/^\\+/, '');
  if (!trimmedBoth) return '';
  return `(?i)\\\\${escapeGoRe2(trimmedBoth)}\\\\`;
}

/**
 * Parses a comma / semicolon / newline separated string into trimmed non-empty items.
 */
export function splitRuleTokens(raw: string): string[] {
  return raw
    .split(/[\r\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export interface EffectiveProcessMatchers {
  activeRuleCount: number;
  processNames: string[];
  pathRegexes: string[];
}

/**
 * Aggregates and deduplicates all enabled rules into effective `process_name` and
 * `process_path_regex` arrays, stripping protected relay infrastructure binaries to
 * guarantee loop safety.
 */
export function collectEffectiveProcessMatchers(
  rules: ProcessTunRule[]
): EffectiveProcessMatchers {
  const procSeen = new Set<string>();
  const processNames: string[] = [];
  const regexSeen = new Set<string>();
  const pathRegexes: string[] = [];
  let activeRuleCount = 0;

  for (const rule of rules) {
    if (!rule.enabled) continue;
    let ruleContributed = false;

    for (const rawName of rule.processNames ?? []) {
      const name = normalizeProcessName(rawName);
      if (!name) continue;
      const lower = name.toLowerCase();
      if (PROTECTED_LOWER_SET.has(lower)) continue;
      if (!procSeen.has(lower)) {
        procSeen.add(lower);
        processNames.push(name);
      }
      ruleContributed = true;
    }

    for (const rawDir of rule.directoryPaths ?? []) {
      const regex = directoryPathToSingBoxRegex(rawDir);
      if (!regex) continue;
      if (!regexSeen.has(regex)) {
        regexSeen.add(regex);
        pathRegexes.push(regex);
      }
      ruleContributed = true;
    }

    for (const rawRegex of rule.pathRegexes ?? []) {
      const regex = rawRegex.trim();
      if (!regex) continue;
      if (!regexSeen.has(regex)) {
        regexSeen.add(regex);
        pathRegexes.push(regex);
      }
      ruleContributed = true;
    }

    if (ruleContributed) {
      activeRuleCount += 1;
    }
  }

  return {
    activeRuleCount,
    processNames,
    pathRegexes,
  };
}

export interface BuiltSingBoxTunConfig {
  configObj: Record<string, unknown>;
  configJson: string;
  interfaceName: string;
  effectiveEngine: TunnelEngineType;
  activeRuleCount: number;
  matchedProcessNames: string[];
  matchedPathRegexes: string[];
}

/**
 * Generates a sing-box 1.12–1.14+ JSON configuration implementing Windows per-process split-TUN:
 * - Intercepts ONLY traffic belonging to enabled `process_name` / `process_path_regex` rules
 * - All other processes on Windows fall through to `route.final = "direct"`
 * - Defaults to IPv4-only TUN (`172.19.0.1/30`) so Windows without native IPv6 does not receive
 *   a synthetic `::/0` route that breaks Happy Eyeballs on dual-stack sites (e.g. `wx.qq.com`)
 *   via local TUN TCP handshake; dual-stack IPv6 TUN is opt-in via `dnsStrategy === "prefer_ipv6"`
 * - In IPv4-only TUN mode, answers `AAAA` queries for matched processes with empty `NOERROR` so
 *   proxied apps cannot leak over a host's physical IPv6 interface
 * - Explicitly hijacks port 53 (UDP & TCP DNS) before `ip_is_private` without imposing global
 *   `sniff` overhead/interference on unproxied browsers' direct traffic
 * - Private/loopback/LAN ranges are excluded from TUN at both route-table and rule layers
 * - Relay infrastructure processes (`ssh.exe`, `hysteria.exe`, `sing-box.exe`, `SSH Relay Studio.exe`)
 *   always go `direct` + `route.auto_detect_interface = true` to prevent routing loops
 * - Resolves DNS for matched processes over TCP via `relay-proxy` (works on both OpenSSH & Hysteria 2)
 */
export function buildSingBoxTunConfig(
  node: Pick<NodeProfile, 'mode' | 'localPort' | 'engine'>,
  prefs: ProcessTunPrefs,
  options?: {
    fallbackActive?: boolean;
    interfaceName?: string;
  }
): BuiltSingBoxTunConfig {
  if (!Number.isInteger(node.localPort) || node.localPort < 1 || node.localPort > 65535) {
    throw new Error(`本地代理端口无效: ${node.localPort}`);
  }

  const matchers = collectEffectiveProcessMatchers(prefs.rules ?? []);
  if (matchers.processNames.length === 0 && matchers.pathRegexes.length === 0) {
    throw new Error('请至少启用一条包含进程名或程序目录的透明代理规则');
  }

  const interfaceName = (options?.interfaceName || DEFAULT_PROCESS_TUN_INTERFACE).trim();
  const effectiveEngine: TunnelEngineType = options?.fallbackActive
    ? 'openssh'
    : (node.engine ?? 'openssh');
  const isTcpOnlyRelay = node.mode === 'localForward' || effectiveEngine !== 'hysteria2';
  const remoteDnsServer = (prefs.remoteDnsServer || DEFAULT_REMOTE_DNS_SERVER).trim() || DEFAULT_REMOTE_DNS_SERVER;
  const dnsStrategy = prefs.dnsStrategy || 'prefer_ipv4';
  const enableIpv6Tun = dnsStrategy === 'prefer_ipv6';

  const dnsRules: Array<Record<string, unknown>> = [];
  if (!enableIpv6Tun) {
    // Prevent proxied apps from resolving AAAA and bypassing the IPv4-only TUN via physical IPv6
    if (matchers.processNames.length > 0) {
      dnsRules.push({
        query_type: ['AAAA'],
        process_name: matchers.processNames,
        action: 'predefined',
        rcode: 'NOERROR',
      });
    }
    if (matchers.pathRegexes.length > 0) {
      dnsRules.push({
        query_type: ['AAAA'],
        process_path_regex: matchers.pathRegexes,
        action: 'predefined',
        rcode: 'NOERROR',
      });
    }
  }
  if (matchers.processNames.length > 0) {
    dnsRules.push({
      process_name: matchers.processNames,
      action: 'route',
      server: 'dns-remote',
    });
  }
  if (matchers.pathRegexes.length > 0) {
    dnsRules.push({
      process_path_regex: matchers.pathRegexes,
      action: 'route',
      server: 'dns-remote',
    });
  }

  const relayOutbound: Record<string, unknown> =
    node.mode === 'localForward'
      ? {
          type: 'http',
          tag: 'relay-proxy',
          server: '127.0.0.1',
          server_port: node.localPort,
        }
      : {
          type: 'socks',
          tag: 'relay-proxy',
          server: '127.0.0.1',
          server_port: node.localPort,
          version: '5',
          ...(isTcpOnlyRelay ? { network: 'tcp' } : {}),
        };

  const routeRules: Array<Record<string, unknown>> = [
    { port: 53, action: 'hijack-dns' },
    { ip_is_private: true, action: 'route', outbound: 'direct' },
    {
      process_name: [...PROTECTED_RELAY_PROCESS_NAMES],
      action: 'route',
      outbound: 'direct',
    },
  ];

  // In OpenSSH / TCP-only mode, reject UDP/443 (QUIC) ONLY for matched apps so Chromium/Go
  // immediately fall back to TCP TLS instead of stalling on UDP timeouts.
  if (isTcpOnlyRelay && prefs.blockQuicOnSsh !== false) {
    if (matchers.processNames.length > 0) {
      routeRules.push({
        network: 'udp',
        port: 443,
        process_name: matchers.processNames,
        action: 'reject',
      });
    }
    if (matchers.pathRegexes.length > 0) {
      routeRules.push({
        network: 'udp',
        port: 443,
        process_path_regex: matchers.pathRegexes,
        action: 'reject',
      });
    }
  }

  if (matchers.processNames.length > 0) {
    routeRules.push({
      process_name: matchers.processNames,
      action: 'route',
      outbound: 'relay-proxy',
    });
  }
  if (matchers.pathRegexes.length > 0) {
    routeRules.push({
      process_path_regex: matchers.pathRegexes,
      action: 'route',
      outbound: 'relay-proxy',
    });
  }

  const tunAddresses = enableIpv6Tun
    ? ['172.19.0.1/30', 'fdfe:dcba:9876::1/126']
    : ['172.19.0.1/30'];

  const routeExcludeAddresses = enableIpv6Tun
    ? [
        '127.0.0.0/8',
        '10.0.0.0/8',
        '172.16.0.0/12',
        '192.168.0.0/16',
        '169.254.0.0/16',
        '100.64.0.0/10',
        '::1/128',
        'fc00::/7',
        'fe80::/10',
      ]
    : [
        '127.0.0.0/8',
        '10.0.0.0/8',
        '172.16.0.0/12',
        '192.168.0.0/16',
        '169.254.0.0/16',
        '100.64.0.0/10',
      ];

  const configObj: Record<string, unknown> = {
    log: {
      level: 'info',
      timestamp: true,
    },
    dns: {
      servers: [
        {
          type: 'local',
          tag: 'dns-local',
        },
        {
          type: 'tcp',
          tag: 'dns-remote',
          server: remoteDnsServer,
          server_port: 53,
          detour: 'relay-proxy',
        },
      ],
      rules: dnsRules,
      final: 'dns-local',
      strategy: dnsStrategy,
    },
    inbounds: [
      {
        type: 'tun',
        tag: 'tun-in',
        interface_name: interfaceName,
        address: tunAddresses,
        mtu: DEFAULT_PROCESS_TUN_MTU,
        auto_route: true,
        strict_route: false,
        route_exclude_address: routeExcludeAddresses,
        stack: 'mixed',
      },
    ],
    outbounds: [
      {
        type: 'direct',
        tag: 'direct',
      },
      relayOutbound,
    ],
    route: {
      auto_detect_interface: true,
      default_domain_resolver: 'dns-local',
      rules: routeRules,
      final: 'direct',
    },
  };

  return {
    configObj,
    configJson: JSON.stringify(configObj, null, 2),
    interfaceName,
    effectiveEngine,
    activeRuleCount: matchers.activeRuleCount,
    matchedProcessNames: matchers.processNames,
    matchedPathRegexes: matchers.pathRegexes,
  };
}

export function parseSingBoxVersion(output: string): string | null {
  const match = output.match(/sing-box\s+version\s+([^\s\r\n]+)/i);
  if (match) return match[1].trim();
  const fallback = output.match(/v?(\d+\.\d+\.\d+(?:-[0-9a-zA-Z.]+)?)/);
  return fallback ? fallback[1] : null;
}

export function diagnoseSingBoxError(output: string): string | null {
  const lower = output.toLowerCase();
  if (!lower.trim()) return null;

  if (
    lower.includes('access is denied') ||
    lower.includes('elevation') ||
    lower.includes('administrator') ||
    lower.includes('operation not permitted') ||
    lower.includes('failed to create adapter')
  ) {
    return '创建虚拟网卡需要 Windows 管理员权限：请点击页面上的「以管理员身份重启」后再开启进程级透明代理。';
  }
  if (lower.includes('wintun') || lower.includes('driver')) {
    return 'Wintun 虚拟网卡驱动初始化失败：请确认已以管理员身份运行，且未被杀毒软件拦截虚拟网卡驱动。';
  }
  if (lower.includes('already exists') || lower.includes('adapter') || lower.includes('interface')) {
    return '虚拟网卡名称或路由冲突：请先关闭 Clash / v2rayN 等其他软件的 TUN 模式后重试。';
  }
  if (lower.includes('invalid regex') || lower.includes('regexp')) {
    return '规则中的自定义路径正则表达式格式有误：请检查高级正则语法（或改用「选择程序目录」自动生成）。';
  }
  if (lower.includes('decode config') || lower.includes('unknown field')) {
    return 'sing-box 版本过旧，无法识别 1.12+ 路由配置格式：请重新一键下载或导入最新版 sing-box (v1.12+)。';
  }
  return null;
}
