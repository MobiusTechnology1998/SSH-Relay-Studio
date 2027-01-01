import { PROXY_TARGETS, findTarget } from './proxyTargets';
import type {
  RelatedApp,
  ProcessTunTarget,
  ProcessTunPrefs,
  ProcessTunRule,
  TunnelEngineType,
} from './types';

export const DEFAULT_PROCESS_TUN_INTERFACE = 'ssh-relay-tun';
export const PROCESS_TUN_IPV4 = '172.19.0.1';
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

// Only restore a known destination from an exact TLS/QUIC server name.
// Never route arbitrary processes based on the site they visit.
export const CHATGPT_STORE_PATH = '(?i)\\\\WindowsApps\\\\OpenAI\\.ChatGPT-Desktop_[^\\\\]+_2p2nqsd0c76g0\\\\';
export const CODEX_STORE_PATH = '(?i)\\\\WindowsApps\\\\OpenAI\\.Codex_[^\\\\]+_2p2nqsd0c76g0\\\\';
export const chatGptStorePattern = new RegExp(
  [CHATGPT_STORE_PATH, CODEX_STORE_PATH].map(rx => rx.slice(4)).join('|'), 'i'
);
const ANTIGRAVITY_HOSTS = [
  'antigravity.google', 'cloudcode-pa.googleapis.com', 'daily-cloudcode-pa.googleapis.com',
  'oauth2.googleapis.com', 'accounts.google.com', 'generativelanguage.googleapis.com',
];
const CHATGPT_HOSTS = [
  'chatgpt.com', 'www.chatgpt.com', 'ws.chatgpt.com', 'desktop.chatgpt.com',
  'auth.openai.com', 'auth0.openai.com', 'chat.openai.com', 'api.openai.com',
  'platform.openai.com', 'cdn.oaistatic.com', 'persistent.oaistatic.com',
  'files.oaiusercontent.com', 'cdn.openai.com', 'challenges.cloudflare.com',
];
// Drive viewer, sign-in, document preview, API and download endpoints.
// Never infer the destination from an IP or rewrite arbitrary Google domains.
const DRIVE_HOSTS = [
  'drive.google.com', 'accounts.google.com', 'docs.google.com',
  'drive.googleapis.com', 'drive.usercontent.google.com', 'drive.googleusercontent.com',
];
const CHATGPT_AND_DRIVE_HOSTS = [...CHATGPT_HOSTS, ...DRIVE_HOSTS];

export const BUILTIN_PROCESS_TUN_PRESETS: ProcessTunPreset[] = [
  ...PROXY_TARGETS.map(target => ({
    id: target.id,
    name: target.id === 'chatgpt' ? 'ChatGPT 桌面版' : target.name,
    description: target.detail,
    processNames: [target.exe],
    directoryPaths: [],
    pathRegexes: target.id === 'antigravity'
      ? ['(?i)\\\\Antigravity\\\\', '(?i)\\\\\\.antigravity\\\\']
      : target.id === 'chatgpt' ? [CHATGPT_STORE_PATH, CODEX_STORE_PATH] : [],
  })),
  {
    id: 'codex',
    name: 'Codex（所有 codex.exe 实例）',
    description: '匹配 codex.exe，包括桌面登录助手、命令行和编辑器中同名的进程。',
    processNames: ['codex.exe'],
    directoryPaths: [],
    pathRegexes: [],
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

export function executablePattern(path: string): string {
  return '(?i)^' + escapeGoRe2(path) + '$';
}

export function relatedAppRule(app: RelatedApp): ProcessTunRule {
  return {
    id: 'tun-rule-helper-' + Date.now(),
    name: 'ChatGPT · ' + app.name,
    enabled: true,
    processNames: [],
    directoryPaths: [],
    pathRegexes: [executablePattern(app.path)],
    presetId: app.name.toLowerCase() === 'codex.exe' ? 'codex-helper' : 'chatgpt-helper',
    description: '精确匹配此路径的所有实例，程序移动或改名后需重新识别。',
  };
}

export function getDefaultProcessTunPrefs(): ProcessTunPrefs {
  const antigravityPreset = BUILTIN_PROCESS_TUN_PRESETS.find(p => p.id === 'antigravity')!;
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

// Legacy presets may include shared tools. Treat only the host as the
// implicit discovery root, never an unrelated copy of an auxiliary program.
export function isDefaultEntry(name: string) {
  return PROXY_TARGETS.some(t => t.exe.toLowerCase() === normalizeProcessName(name).toLowerCase());
}

export function upgradeTargetRules(rules: ProcessTunRule[]) {
  return rules.map(rule => {
    if (!rule.presetId || !findTarget(rule.presetId) || !Array.isArray(rule.pathRegexes)) return rule;
    const preset = BUILTIN_PROCESS_TUN_PRESETS.find(p => p.id === rule.presetId)!;
    const legacyNames = 'Antigravity.exe,language_server_windows_x64.exe,agy.exe,gdrive.exe,gh.exe,gdocs.exe,gsheets.exe,gslides.exe,gcalendar.exe';
    if (rule.presetId === 'antigravity' && rule.processNames?.join(',') === legacyNames &&
        !rule.directoryPaths?.length && rule.pathRegexes.length === 3 &&
        rule.pathRegexes[0] === preset.pathRegexes[0] && rule.pathRegexes[2] === preset.pathRegexes[1] &&
        rule.pathRegexes[1] === directoryPathToSingBoxRegex('.gemini')) {
      return { ...rule, processNames: [...preset.processNames], pathRegexes: [...preset.pathRegexes], description: preset.description };
    }
    if (rule.presetId === 'chatgpt' && rule.pathRegexes.includes(CHATGPT_STORE_PATH) && !rule.pathRegexes.includes(CODEX_STORE_PATH)) {
      return { ...rule, pathRegexes: [...rule.pathRegexes, CODEX_STORE_PATH] };
    }
    return rule;
  });
}
export function discoveryEntries(rules: ProcessTunRule[]): string[] {
  const entries = new Set<string>();
  for (const rule of rules) {
    if (!rule.enabled || rule.followChildren === false) continue;
    for (const raw of rule.processNames ?? []) {
      const name = normalizeProcessName(raw).toLowerCase();
      if (!name.endsWith('.exe') || PROTECTED_LOWER_SET.has(name)) continue;
      if (rule.followChildren || isDefaultEntry(name)) entries.add(name);
    }
  }
  return [...entries];
}

// Compare the user's static choices, never the live child list. Keep this in
// the TUN status so revisiting the tab doesn't prompt for a spurious reload.
export function tunFingerprint(prefs: ProcessTunPrefs) {
  return JSON.stringify([
    prefs.scope ?? "selected", prefs.dnsStrategy, prefs.blockQuicOnSsh, prefs.remoteDnsServer, prefs.customSingBoxPath,
    prefs.scope === 'system' ? [] : prefs.rules.map(r => [r.enabled, r.processNames, r.directoryPaths, r.pathRegexes, r.presetId, r.followChildren]),
  ]);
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
  relayExclusion: string | null;
  chatGptRouting: boolean;
  edgeRouting: boolean;
  chromeRouting: boolean;
  antigravityRouting: boolean;
  codexRouting: boolean;
}

// The relay socket already exists when TUN starts. A "direct" outbound still
// intercepts that socket, so keep the relay IP outside the adapter entirely.
export function relayHostRoute(host: string | undefined, dualStack: boolean): string | null {
  const ip = host?.trim();
  if (!ip) return null;
  const parts = ip.split('.');
  if (parts.length === 4 && parts.every((s) => /^(0|[1-9]\d{0,2})$/.test(s) && Number(s) <= 255)) {
    return ip + '/32';
  }
  if (!dualStack || !ip.includes(':')) return null;
  const raw = ip.replace(/^\[(.*)\]$/, '$1');
  if (!/^[a-f0-9:.]+$/i.test(raw)) return null;
  try {
    return new URL('http://[' + raw + ']/').hostname.slice(1, -1) + '/128';
  } catch {
    return null;
  }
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
  node: ProcessTunTarget,
  prefs: ProcessTunPrefs,
  options?: {
    fallbackActive?: boolean;
    interfaceName?: string;
    childrenFile?: string;
    relayAddresses?: string[];
  }
): BuiltSingBoxTunConfig {
  if (!Number.isInteger(node.localPort) || node.localPort < 1 || node.localPort > 65535) {
    throw new Error(`本地代理端口无效: ${node.localPort}`);
  }

  const system = prefs.scope === 'system';
  const activeRules = system ? [] : prefs.rules ?? [];
  const matchers = collectEffectiveProcessMatchers(activeRules);
  if (!system && matchers.processNames.length === 0 && matchers.pathRegexes.length === 0) {
    throw new Error('请至少启用一条包含进程名或程序目录的透明代理规则');
  }

  const interfaceName = (options?.interfaceName || DEFAULT_PROCESS_TUN_INTERFACE).trim();
  const effectiveEngine: TunnelEngineType = options?.fallbackActive
    ? 'openssh'
    : (node.engine ?? 'openssh');
  const isTcpOnlyRelay = node.mode === 'localForward' || effectiveEngine !== 'hysteria2';
  const remoteDnsServer = (prefs.remoteDnsServer || DEFAULT_REMOTE_DNS_SERVER).trim() || DEFAULT_REMOTE_DNS_SERVER;
  const dnsStrategy = prefs.dnsStrategy || 'prefer_ipv4';
  const enableIpv6Tun = system || dnsStrategy === 'prefer_ipv6';

  const entries = discoveryEntries(activeRules);
  const childrenFile = entries.length ? options?.childrenFile : undefined;
  const childMatch = { rule_set: ['entry-children'] };
  // Some Windows DNS-SD probes contain a binary final label (C0 01).
  // Keep this exact PTR probe local without swallowing valid discovery zones.
  const dnsRules: Array<Record<string, unknown>> = [{
    query_type: ['PTR'],
    domain_regex: ['(?i)^lb\\._dns-sd\\._udp\\.\\\\192\\\\001\\.?$'],
    action: 'predefined',
    rcode: 'NOERROR',
  }];
  if (system) {
    dnsRules.push({ process_name: [...PROTECTED_RELAY_PROCESS_NAMES], action: 'route', server: 'dns-local' });
    if (node.host && !relayHostRoute(node.host, true)) {
      dnsRules.push({ domain: [node.host], action: 'route', server: 'dns-local' });
    }
  }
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

  if (childrenFile) {
    if (!enableIpv6Tun) dnsRules.push({ ...childMatch, query_type: ['AAAA'], action: 'predefined', rcode: 'NOERROR' });
    dnsRules.push({ ...childMatch, action: 'route', server: 'dns-remote' });
  }

  // Match only explicitly enabled apps. Windows executable names are
  // case-insensitive even if the core compares basenames literally.
  function appMatchers(exe: string, paths: string[] = []) {
    const names = matchers.processNames.filter(n => n.toLowerCase() === exe.toLowerCase());
    if (names.length) paths.push('(?i)\\\\' + escapeGoRe2(exe) + '$');
    return [
      ...(names.length ? [{ process_name: names }] : []),
      ...(paths.length ? [{ process_path_regex: paths }] : []),
    ];
  }
  const helpers = (id: string) => activeRules
    .filter(rule => rule.enabled && rule.presetId === id)
    .flatMap(rule => rule.pathRegexes ?? []).map(pattern => pattern.trim()).filter(Boolean);
  const chatGptMatchers = appMatchers('ChatGPT.exe', [
    ...matchers.pathRegexes.filter(r => r === CHATGPT_STORE_PATH || r === CODEX_STORE_PATH),
    ...helpers('chatgpt-helper'),
  ]);
  const edgeMatchers = appMatchers('msedge.exe');
  const chromeMatchers = appMatchers('chrome.exe');
  const antigravityMatchers = appMatchers('Antigravity.exe', helpers('antigravity'));
  const chromeRouting = chromeMatchers.length > 0;
  const antigravityRouting = antigravityMatchers.length > 0;
  const codexMatchers = appMatchers('codex.exe', helpers('codex-helper'));
  const chatGptRouting = chatGptMatchers.length > 0;
  const edgeRouting = edgeMatchers.length > 0;
  const codexRouting = codexMatchers.length > 0;
  // The Windows shared DNS service may issue the lookup on behalf of the app.
  if (chatGptRouting || edgeRouting || chromeRouting || codexRouting) {
    const sharedDns = {
      process_name: ['svchost.exe', 'System'],
      domain_suffix: ['chatgpt.com', 'openai.com', 'oaistatic.com', 'oaiusercontent.com'],
    };
    if (!enableIpv6Tun) {
      dnsRules.push({ ...sharedDns, query_type: ['AAAA'], action: 'predefined', rcode: 'NOERROR' });
    }
    dnsRules.push({ ...sharedDns, action: 'route', server: 'dns-remote' });
  }

  const driveRouting = chatGptRouting || chromeRouting;
  if (antigravityRouting || driveRouting) {
    const domain = [...new Set([
      ...(antigravityRouting ? ANTIGRAVITY_HOSTS : []),
      ...(driveRouting ? DRIVE_HOSTS : []),
    ])];
    const sharedDns = { process_name: ['svchost.exe', 'System'], domain };
    if (!enableIpv6Tun) dnsRules.push({ ...sharedDns, query_type: ['AAAA'], action: 'predefined', rcode: 'NOERROR' });
    dnsRules.push({ ...sharedDns, action: 'route', server: 'dns-remote' });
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

  // In system mode there is no direct public fallback for unsupported UDP.
  if (system && isTcpOnlyRelay) routeRules.push({ network: 'udp', action: 'reject' });

  // In OpenSSH / TCP-only mode, reject UDP/443 (QUIC) ONLY for matched apps so Chromium/Go
  // immediately fall back to TCP TLS instead of stalling on UDP timeouts.
  if (isTcpOnlyRelay && prefs.blockQuicOnSsh !== false) {
    if (childrenFile) routeRules.push({ ...childMatch, network: 'udp', port: 443, action: 'reject' });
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

  function addDomainRouting(outbound: string, rules: Array<Record<string, unknown>>, hosts = CHATGPT_HOSTS) {
    // An IP from the Windows cache can be stale even after the DNS rule
    // changes. Read ClientHello only, without terminating TLS or changing SNI.
    const app = { type: 'logical', mode: 'or', rules };
    const scoped = (criteria: Record<string, unknown>) => ({
      type: 'logical', mode: 'and', rules: [app, criteria],
    });
    routeRules.push({
      ...scoped({ port: 443 }), action: 'sniff', sniffer: ['tls', 'quic'], timeout: '500ms',
    });
    for (const host of hosts) {
      routeRules.push({
        ...scoped({ port: 443, protocol: ['tls', 'quic'], domain: [host] }),
        action: 'route', outbound, override_address: host,
      });
    }
    // A distinct tag lets us attribute the outbound without logging other apps.
    routeRules.push({ ...app, action: 'route', outbound });
  }

  // Prefer the explicit Codex tag even for an executable in the ChatGPT Store directory.
  if (codexRouting) addDomainRouting('codex-relay', codexMatchers);
  if (chatGptRouting) addDomainRouting('chatgpt-relay', chatGptMatchers, CHATGPT_AND_DRIVE_HOSTS);
  if (edgeRouting) addDomainRouting('edge-relay', edgeMatchers);
  if (chromeRouting) addDomainRouting('chrome-relay', chromeMatchers, CHATGPT_AND_DRIVE_HOSTS);
  if (antigravityRouting) addDomainRouting('antigravity-relay', antigravityMatchers, ANTIGRAVITY_HOSTS);
  if (childrenFile) {
    const hosts = [
      ...(entries.includes('chatgpt.exe') ? CHATGPT_HOSTS : []),
      ...(entries.includes('antigravity.exe') ? ANTIGRAVITY_HOSTS : []),
    ];
    if (hosts.length) addDomainRouting('child-relay', [childMatch], hosts);
    else routeRules.push({ ...childMatch, action: 'route', outbound: 'child-relay' });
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

  const tunAddresses = [PROCESS_TUN_IPV4 + '/30'];
  if (enableIpv6Tun) tunAddresses.push('fdfe:dcba:9876::1/126');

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

  const relayExclusion = relayHostRoute(node.host, enableIpv6Tun);
  if (relayExclusion) routeExcludeAddresses.push(relayExclusion);
  for (const address of options?.relayAddresses ?? []) {
    const route = relayHostRoute(address, enableIpv6Tun);
    if (route && !routeExcludeAddresses.includes(route)) routeExcludeAddresses.push(route);
  }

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
      final: system ? 'dns-remote' : 'dns-local',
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
      ...(chatGptRouting ? [{ ...relayOutbound, tag: 'chatgpt-relay' }] : []),
      ...(chromeRouting ? [{ ...relayOutbound, tag: 'chrome-relay' }] : []),
      ...(antigravityRouting ? [{ ...relayOutbound, tag: 'antigravity-relay' }] : []),
      ...(edgeRouting ? [{ ...relayOutbound, tag: 'edge-relay' }] : []),
      ...(codexRouting ? [{ ...relayOutbound, tag: 'codex-relay' }] : []),
      ...(childrenFile ? [{ ...relayOutbound, tag: 'child-relay' }] : []),
    ],
    route: {
      ...(childrenFile ? { rule_set: [
        { type: 'local', tag: 'entry-children', format: 'source', path: childrenFile },
      ] } : {}),
      auto_detect_interface: true,
      default_domain_resolver: 'dns-local',
      rules: routeRules,
      final: system ? 'relay-proxy' : 'direct',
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
    relayExclusion,
    chatGptRouting,
    edgeRouting,
    chromeRouting,
    antigravityRouting,
    codexRouting,
  };
}

export function parseSingBoxVersion(output: string): string | null {
  const match = output.match(/sing-box\s+version\s+([^\s\r\n]+)/i);
  if (match) return match[1].trim();
  const fallback = output.match(/v?(\d+\.\d+\.\d+(?:-[0-9a-zA-Z.]+)?)/);
  return fallback ? fallback[1] : null;
}

// Wintun reports both errors together while Windows removes a stale device.
// A name collision by itself can belong to another active application.
export function isTransientTunConflict(output: string): boolean {
  return /configure tun interface:\s*\(create adapter:\s*(?:Cannot create a file when that file already exists\.|当文件已存在时，无法创建该文件。)\s*\|\s*open existing adapter:\s*(?:Element not found\.|找不到元素。)\)/i.test(output);
}

export function diagnoseSingBoxError(output: string): string | null {
  const lower = output.toLowerCase();
  if (!lower.trim()) return null;
  if (isTransientTunConflict(output)) {
    return 'Windows 提示同名 Wintun 网卡已存在，但无法打开。请稍候再试，若仍失败，请检查是否有其他程序占用同名网卡。';
  }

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
