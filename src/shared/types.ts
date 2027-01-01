export type AppRole = 'unset' | 'clientA' | 'serverB';

export type TunnelMode = 'socks5' | 'localForward';

export type TunnelEngineType = 'openssh' | 'hysteria2';

export interface NodeProfile {
  id: string;
  name: string;
  host: string;
  sshPort: number;
  username: string;
  mode: TunnelMode;
  localPort: number;
  remoteProxyPort: number; // Used when mode === 'localForward' (e.g. 7890 for Clash/v2rayN on B)
  privateKeyPath: string; // Empty means default ~/.ssh/id_ed25519
  expectedHostKey?: string; // Optional host public key from B pairing token
  compression?: boolean; // Default false (HTTPS/TLS does not benefit from SSH -C)
  serverAliveInterval?: number; // Default 15 seconds
  serverAliveCountMax?: number; // Default 3
  forceIpv4?: boolean; // Default true: avoid slow/broken IPv6 fallback on cross-border routes
  preferFastCipher?: boolean; // Default true: prioritize AES-GCM / ChaCha20 hardware-accelerated ciphers
  healthCheckEnabled?: boolean; // Default true: active end-to-end tunnel liveness probe
  healthCheckIntervalSec?: number; // Default 25 seconds
  poolSize?: number; // Default 3 (1-6): parallel SSH tunnels behind local balancer to mitigate TCP HOL blocking
  rotationIntervalMin?: number; // Default 0 (disabled): periodic Make-Before-Break worker rotation in minutes
  // Step 3: Pluggable Transport Engine (QUIC / Hysteria 2 for cross-border high-loss weak networks)
  engine?: TunnelEngineType; // Default 'openssh'
  autoFallbackToSsh?: boolean; // Default true: if UDP/QUIC is blocked, fall back seamlessly to OpenSSH pool
  quicUdpPort?: number; // Default 53623
  quicAuthToken?: string;
  quicCertPinSha256?: string;
  quicSni?: string; // Default 'www.bing.com'
  quicObfsPassword?: string; // Optional Salamander obfuscation password
  quicUpMbps?: number; // Default 20 (client upload Mbps for Brutal congestion control)
  quicDownMbps?: number; // Default 50 (client download Mbps for Brutal congestion control)
  quicPortRange?: string; // Optional UDP port hopping spec, e.g. "53620-53650" (requires server/router DNAT)
  quicHopIntervalSec?: number; // Optional port hopping interval in seconds (default 30, range 10-300)
  notes?: string;
}

export interface BrowserPrefs {
  selectedBrowser: 'edge' | 'chrome' | 'custom';
  customBrowserPath: string;
  userDataDir: string; // Empty means default %LOCALAPPDATA%\Edge or Chrome
  useHostResolverRules: boolean; // Default false per ssh.md 5.3 & 6
  disableQuic?: boolean; // Default true in OpenSSH SOCKS5 mode to avoid HTTP/3 UDP fallback latency
  startUrl: string;
}

export type ProxiedAppLaunchMode = 'auto' | 'envOnly' | 'chromiumArgs';

export interface ProxiedAppProfile {
  id: string;
  name: string;
  exePath: string;
  args?: string;
  cwd?: string;
  launchMode: ProxiedAppLaunchMode;
  /** Optional isolated --user-data-dir for Chromium/Electron apps */
  isolatedProfile?: boolean;
}

export interface DetectedDesktopApp {
  id: string;
  name: string;
  exePath: string;
  category: 'editor' | 'terminal' | 'chat' | 'browser' | 'other';
  suggestedMode: ProxiedAppLaunchMode;
}

export type ProcessTunTarget = Pick<NodeProfile, 'mode' | 'localPort' | 'engine'> & {
  host?: string; // Omitted when previewing without a configured node.
};

export interface RelatedApp {
  name: string;
  path: string;
  listener: boolean;
  descendant: boolean;
}

export interface ProcessTunRule {
  id: string;
  name: string;
  enabled: boolean;
  /** Executable basenames to intercept, e.g. ["Antigravity.exe", "gdrive.exe"] */
  processNames: string[];
  /** Folder paths whose executables will be intercepted, regardless of their parents */
  directoryPaths: string[];
  /** Optional advanced Go RE2 regex patterns matched against full process path */
  pathRegexes: string[];
  description?: string;
  presetId?: string;
  /** When unset, only built-in target executables start child discovery. */
  followChildren?: boolean;
}

export type ProcessTunDnsStrategy = 'prefer_ipv4' | 'ipv4_only' | 'prefer_ipv6';

export type CaptureScope = 'selected' | 'system';

export interface ProcessTunPrefs {
  /** Set at activation. Never replace the user's per-app selections. */
  scope?: CaptureScope;
  entryPaths?: Record<string, string>;
  rules: ProcessTunRule[];
  dnsStrategy: ProcessTunDnsStrategy;
  blockQuicOnSsh: boolean;
  remoteDnsServer: string;
  customSingBoxPath?: string;
}

export type ProcessTunState = 'stopped' | 'starting' | 'running' | 'error';

export interface ChildDiscoveryStatus {
  state: 'starting' | 'watching' | 'polling' | 'retrying' | 'error';
  entries: string[];
  children: string[];
}

export interface ProcessTunStatus {
  startupDetail?: string;
  scope?: CaptureScope;
  discovery?: ChildDiscoveryStatus;
  appliedFingerprint?: string;
  state: ProcessTunState;
  pid: number | null;
  startedAt: number | null;
  interfaceName: string;
  targetLocalPort: number | null;
  targetMode: TunnelMode | null;
  targetEngine: TunnelEngineType | null;
  activeRuleCount: number;
  matchedProcessCount: number;
  matchedPathRegexCount: number;
  configPath: string | null;
  lastError: string | null;
  diagnosticHint: string | null;
}

export interface AppSettings {
  role: AppRole;
  nodes: NodeProfile[];
  activeNodeId: string | null;
  autoStart: boolean;
  autoConnectOnLaunch: boolean;
  autoCaptureOnLaunch: boolean;
  minimizeToTray: boolean;
  customOpenSshDir?: string; // Optional path to newer Win32-OpenSSH directory (v9.8+)
  customHysteriaPath?: string; // Optional path to hysteria.exe binary
  browser: BrowserPrefs;
  proxiedApps: ProxiedAppProfile[];
  processTun: ProcessTunPrefs;
  serverPrefs: {
    targetPort: number;
    useAdminAuthorizedKeys: boolean;
    customAuthorizedKeysPath: string;
    quicUdpPort?: number;
    quicPortRange?: string;
    quicSni?: string;
    quicMaxUpMbps?: number;
    quicMaxDownMbps?: number;
    quicEnableObfs?: boolean;
  };
}

export type TunnelStatusState =
  | 'disconnected'
  | 'connecting'
  | 'connected'
  | 'reconnecting'
  | 'error';

export interface TunnelWorkerSummary {
  id: string;
  slotIndex: number;
  internalPort: number;
  pid: number | null;
  state: 'starting' | 'healthy' | 'reconnecting' | 'draining' | 'stopped';
  latencyMs: number | null;
  activeConnections: number;
  reconnectCount: number;
}

export interface TunnelStatus {
  waitingForNetwork?: boolean;
  state: TunnelStatusState;
  nodeId: string | null;
  nodeName: string | null;
  mode: TunnelMode;
  activeEngine: TunnelEngineType;
  fallbackActive: boolean;
  localPort: number;
  pid: number | null;
  connectedSince: number | null;
  reconnectCount: number;
  nextRetryAt: number | null;
  lastHealthCheckAt: number | null;
  lastHealthLatencyMs: number | null;
  poolSize: number;
  healthyWorkers: number;
  activeConnections: number;
  totalBytesUp: number;
  totalBytesDown: number;
  speedUpBps: number;
  speedDownBps: number;
  workers: TunnelWorkerSummary[];
  runningConfigHash?: string | null;
  lastError: string | null;
  diagnosticHint: string | null;
}

export interface LogEntry {
  id: string;
  timestamp: number;
  level: 'info' | 'warn' | 'error' | 'success';
  source: 'system' | 'clientA' | 'serverB' | 'tunnel';
  message: string;
}

export interface OpenSshVersionInfo {
  raw: string;
  version: string | null;
  major: number | null;
  minor: number | null;
  isLegacy: boolean; // True when OpenSSH < 9.0 (e.g. Win10/Server 2019 built-in 7.7/8.1)
}

export interface BinaryStatusInfo {
  installed: boolean;
  path: string;
  version: string | null;
}

export interface EnvironmentInfo {
  platform: NodeJS.Platform;
  isWindows: boolean;
  isAdmin: boolean;
  hostname: string;
  username: string;
  appVersion: string;
  userDataDir: string;
  sshClientAvailable: boolean;
  sshClientPath: string;
  sshClientVersion: OpenSshVersionInfo;
  hysteriaClient: BinaryStatusInfo;
  singBoxClient: BinaryStatusInfo;
}

export interface KeyPairInfo {
  exists: boolean;
  privateKeyPath: string;
  publicKeyPath: string;
  publicKey: string;
  fingerprint: string;
}

export interface HostKeyScanResult {
  success: boolean;
  host: string;
  port: number;
  entries: Array<{
    keyType: string;
    keyData: string;
    fingerprint: string;
    rawLine: string;
  }>;
  alreadyTrusted: boolean;
  error?: string;
}

export interface SecurityCheckResult {
  tcpReachable: boolean;
  tcpDetail: string;
  keyAuthPassed: boolean;
  remoteHostname: string;
  keyAuthDetail: string;
  passwordAuthDisabled: boolean;
  passwordAuthDetail: string;
}

export interface DiagnosticsResult {
  localPortListening: boolean;
  localPortDetail: string;
  exitIp: string | null;
  exitIpDetail: string;
  targetSiteOk: boolean;
  targetSiteStatus: string;
  targetSiteLatencyMs: number | null;
}

export interface DetectedBrowser {
  id: 'edge' | 'chrome';
  name: string;
  path: string;
  exists: boolean;
}

export interface QuicPairingInfo {
  udpPort: number;
  authToken: string;
  certPinSha256: string;
  sni: string;
  obfsPassword?: string;
  portRange?: string;
  hopIntervalSec?: number;
}

export interface PairingPayload {
  version: 1;
  name: string;
  host: string;
  sshPort: number;
  username: string;
  hostPublicKey?: string;
  quic?: QuicPairingInfo;
  createdAt: number;
}

// ===== Device B (Server) Types =====

export interface OpenSshServiceStatus {
  installed: boolean;
  capabilityName: string;
  serviceExists: boolean;
  status: 'Running' | 'Stopped' | 'Unknown' | 'NotInstalled';
  startType: string;
  failureRecoveryConfigured: boolean;
  failureRecoveryDetail: string;
  sshdVersion?: OpenSshVersionInfo;
}

export interface QuicServerConfigInput {
  udpPort: number;
  portRange?: string; // Optional UDP port hopping range, e.g. "53623-53642"
  sni: string;
  maxUpMbps: number;
  maxDownMbps: number;
  enableObfs: boolean;
}

export interface QuicServerStatus {
  binaryInstalled: boolean;
  binaryPath: string;
  binaryVersion: string | null;
  configured: boolean;
  running: boolean;
  pid: number | null;
  udpPort: number;
  portRange: string;
  sni: string;
  authToken: string;
  obfsPassword: string;
  certPinSha256: string;
  maxUpMbps: number;
  maxDownMbps: number;
  startupTaskConfigured: boolean;
  hopRelayInstalled: boolean;
  hopRelayBinaryPath: string;
  hopRelayBinaryVersion: string | null;
  hopRelayRunning: boolean;
  hopRelayPid: number | null;
  hopRelayPortCount: number;
  hopRelayStartupTaskConfigured: boolean;
  lastError: string | null;
}

export interface SshdConfigState {
  exists: boolean;
  path: string;
  backupExists: boolean;
  port: number;
  pubkeyAuthentication: boolean;
  passwordAuthentication: boolean;
  tcpKeepAlive: boolean;
  clientAliveInterval: number;
  clientAliveCountMax: number;
  useDns: boolean;
  compression: string;
  maxSessions: number;
  maxStartups: string;
  hasMatchAdminBlock: boolean;
  rawContent: string;
}

export interface AuthorizedKeyEntry {
  id: string;
  keyType: string;
  keyData: string;
  comment: string;
  fingerprint: string;
  rawLine: string;
}

export interface AuthorizedKeysState {
  filePath: string;
  exists: boolean;
  isAdminPath: boolean;
  keys: AuthorizedKeyEntry[];
  permissionsValid: boolean;
  permissionsRaw: string;
}

export interface FirewallRuleInfo {
  name: string;
  displayName: string;
  enabled: boolean;
  action: string;
  localPort: string;
}

export interface WindowsUpdatePolicyState {
  auOptions: number | null;
  noAutoRebootWithLoggedOnUsers: number | null;
  autoRebootDisabled: boolean;
}

export interface ServerSystemTuningState {
  sleepDisabled: boolean;
  standbyTimeoutAcSec: number | null;
  tcpAutoTuning: string;
  tcpCongestionProvider: string;
  tcpEcnCapability: string;
  tcpTimestamps: string;
  tuned: boolean;
}

export interface ActiveConnectionInfo {
  protocol: string;
  localAddress: string;
  remoteAddress: string;
  remoteIp: string;
  state: string;
  pid: string;
  category: 'ssh' | 'rdp';
}

export interface ServerOverview {
  service: OpenSshServiceStatus;
  config: SshdConfigState;
  authorizedKeys: AuthorizedKeysState;
  firewallRules: FirewallRuleInfo[];
  updatePolicy: WindowsUpdatePolicyState;
  systemTuning: ServerSystemTuningState;
  quicServer: QuicServerStatus;
  listeningPorts: string[];
  activeConnections: ActiveConnectionInfo[];
  detectedPublicIp: string | null;
  localIps: string[];
  hostPublicKey: string | null;
}

export interface ActionResult<T = void> {
  ok: boolean;
  message: string;
  data?: T;
  cancelled?: boolean;
}
