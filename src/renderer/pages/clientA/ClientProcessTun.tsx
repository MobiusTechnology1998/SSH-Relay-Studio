import React, { useMemo, useState } from 'react';
import {
  BUILTIN_PROCESS_TUN_PRESETS,
  collectEffectiveProcessMatchers,
  createRuleFromPreset,
  DEFAULT_REMOTE_DNS_SERVER,
  normalizeProcessName,
  splitRuleTokens,
  type ProcessTunPreset,
} from '../../../shared/singBoxConfig';
import type {
  AppSettings,
  EnvironmentInfo,
  NodeProfile,
  ProcessTunDnsStrategy,
  ProcessTunRule,
  ProcessTunStatus,
  ProxiedAppProfile,
  TunnelStatus,
} from '../../../shared/types';
import {
  IconCheck,
  IconCopy,
  IconPower,
  IconRefresh,
  IconShield,
  IconWrench,
} from '../../components/Icons';
import { Modal } from '../../components/Modal';
import { StatusBadge } from '../../components/StatusBadge';

interface ClientProcessTunProps {
  envInfo: EnvironmentInfo | null;
  settings: AppSettings;
  tunnelStatus: TunnelStatus;
  processTunStatus: ProcessTunStatus;
  activeNode: NodeProfile | null;
  onUpdateSettings: (patch: Partial<AppSettings>) => Promise<void>;
  onRefreshEnv: () => Promise<void>;
  onNotify: (type: 'success' | 'error' | 'warn' | 'info', msg: string) => void;
  onNavigate: (tab: string) => void;
}

interface RuleEditorDraft {
  id: string;
  isNew: boolean;
  name: string;
  description: string;
  enabled: boolean;
  processNamesText: string;
  directoryPathsText: string;
  pathRegexesText: string;
  presetId?: string;
}

function createEmptyDraft(): RuleEditorDraft {
  return {
    id: `tun-rule-${Date.now()}`,
    isNew: true,
    name: '',
    description: '',
    enabled: true,
    processNamesText: '',
    directoryPathsText: '',
    pathRegexesText: '',
  };
}

function ruleToDraft(rule: ProcessTunRule): RuleEditorDraft {
  return {
    id: rule.id,
    isNew: false,
    name: rule.name,
    description: rule.description || '',
    enabled: rule.enabled,
    processNamesText: (rule.processNames ?? []).join('\n'),
    directoryPathsText: (rule.directoryPaths ?? []).join('\n'),
    pathRegexesText: (rule.pathRegexes ?? []).join('\n'),
    presetId: rule.presetId,
  };
}

function computeRulesFingerprint(
  rules: ProcessTunRule[],
  dnsStrategy: ProcessTunDnsStrategy,
  blockQuicOnSsh: boolean,
  remoteDnsServer: string
): string {
  return JSON.stringify({
    rules: rules.map((r) => ({
      e: r.enabled,
      p: r.processNames,
      d: r.directoryPaths,
      x: r.pathRegexes,
    })),
    dnsStrategy,
    blockQuicOnSsh,
    remoteDnsServer,
  });
}

export const ClientProcessTun: React.FC<ClientProcessTunProps> = ({
  envInfo,
  settings,
  tunnelStatus,
  processTunStatus,
  activeNode,
  onUpdateSettings,
  onRefreshEnv,
  onNotify,
  onNavigate,
}) => {
  const [busy, setBusy] = useState(false);
  const [binaryBusy, setBinaryBusy] = useState(false);
  const [showGuide, setShowGuide] = useState(true);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [editingDraft, setEditingDraft] = useState<RuleEditorDraft | null>(null);
  const [includeParentDirOnPickExe, setIncludeParentDirOnPickExe] = useState(true);
  const [showRegexField, setShowRegexField] = useState(false);
  const [previewJson, setPreviewJson] = useState<string | null>(null);
  const [appliedFingerprint, setAppliedFingerprint] = useState<string | null>(null);

  const tunPrefs = settings.processTun;
  const rules = tunPrefs.rules ?? [];

  const effectiveMatchers = useMemo(() => collectEffectiveProcessMatchers(rules), [rules]);
  const currentFingerprint = useMemo(
    () =>
      computeRulesFingerprint(
        rules,
        tunPrefs.dnsStrategy,
        tunPrefs.blockQuicOnSsh,
        tunPrefs.remoteDnsServer
      ),
    [rules, tunPrefs.dnsStrategy, tunPrefs.blockQuicOnSsh, tunPrefs.remoteDnsServer]
  );

  const isTunRunning =
    processTunStatus.state === 'running' || processTunStatus.state === 'starting';
  const isTunnelConnected = tunnelStatus.state === 'connected';
  const needsAdmin = Boolean(envInfo?.isWindows && !envInfo.isAdmin);
  const singBoxReady = Boolean(envInfo?.singBoxClient?.installed);
  const configPendingReload = Boolean(
    isTunRunning && appliedFingerprint && appliedFingerprint !== currentFingerprint
  );

  const proxyTarget = activeNode ?? {
    mode: 'socks5' as const,
    localPort: 1080,
    engine: 'openssh' as const,
  };

  const updateTunPrefs = async (patch: Partial<typeof tunPrefs>) => {
    await onUpdateSettings({
      processTun: {
        ...tunPrefs,
        ...patch,
      },
    });
  };

  const handleRelaunchAdminClientA = async () => {
    const res = await window.relayApi.relaunchAsAdmin('clientA');
    onNotify(res.ok ? 'info' : 'error', res.message);
  };

  const handleDownloadSingBox = async () => {
    setBinaryBusy(true);
    try {
      const res = await window.relayApi.downloadSingBoxBinary();
      onNotify(res.ok ? 'success' : 'error', res.message);
      await onRefreshEnv();
    } finally {
      setBinaryBusy(false);
    }
  };

  const handleImportSingBox = async () => {
    const file = await window.relayApi.selectFile(
      '选择本地 sing-box.exe 或官方 .zip 发布包',
      [{ name: 'sing-box 可执行文件或压缩包', extensions: ['exe', 'zip'] }]
    );
    if (!file) return;
    setBinaryBusy(true);
    try {
      const res = await window.relayApi.importSingBoxBinary(file);
      onNotify(res.ok ? 'success' : 'error', res.message);
      await onRefreshEnv();
    } finally {
      setBinaryBusy(false);
    }
  };

  const handleStartTunnelFirst = async () => {
    if (!activeNode) {
      onNotify('warn', '请先添加一个中转节点（设备 B）');
      onNavigate('nodes');
      return;
    }
    setBusy(true);
    try {
      const res = await window.relayApi.startTunnel(activeNode.id);
      onNotify(res.ok ? 'success' : 'error', res.message);
    } finally {
      setBusy(false);
    }
  };

  const handleToggleTun = async () => {
    setBusy(true);
    try {
      if (isTunRunning) {
        const res = await window.relayApi.stopProcessTun();
        if (res.ok) setAppliedFingerprint(null);
        onNotify(res.ok ? 'info' : 'error', res.message);
      } else {
        if (!activeNode) {
          onNotify('warn', '请先在「中转节点管理」添加一个节点并连接主隧道');
          onNavigate('nodes');
          return;
        }
        const res = await window.relayApi.startProcessTun(activeNode.id);
        if (res.ok) setAppliedFingerprint(currentFingerprint);
        onNotify(res.ok ? 'success' : 'error', res.message);
      }
    } finally {
      setBusy(false);
    }
  };

  const handleReloadTun = async () => {
    if (!activeNode) return;
    setBusy(true);
    try {
      const res = await window.relayApi.reloadProcessTun(activeNode.id);
      if (res.ok) setAppliedFingerprint(currentFingerprint);
      onNotify(res.ok ? 'success' : 'error', res.message);
    } finally {
      setBusy(false);
    }
  };

  const handlePreviewConfig = async () => {
    const res = await window.relayApi.previewProcessTunConfig(proxyTarget, tunPrefs);
    if (!res.ok || !res.data) {
      onNotify('warn', res.message);
      return;
    }
    setPreviewJson(res.data);
  };

  const handleToggleRule = async (ruleId: string, enabled: boolean) => {
    const nextRules = rules.map((r) => (r.id === ruleId ? { ...r, enabled } : r));
    await updateTunPrefs({ rules: nextRules });
    if (isTunRunning) {
      onNotify('info', '规则状态已变更，点击上方「应用最新规则重载」立即生效');
    }
  };

  const handleDeleteRule = async (ruleId: string) => {
    const nextRules = rules.filter((r) => r.id !== ruleId);
    await updateTunPrefs({ rules: nextRules });
    onNotify('info', '已移除该透明代理规则');
  };

  const handleQuickAddPreset = async (preset: ProcessTunPreset) => {
    const exists = rules.some(
      (r) => r.presetId === preset.id || r.name.trim().toLowerCase() === preset.name.toLowerCase()
    );
    if (exists) {
      onNotify('info', `「${preset.name}」已在规则列表中`);
      return;
    }
    const nextRule = createRuleFromPreset(preset, true);
    await updateTunPrefs({ rules: [...rules, nextRule] });
    onNotify(
      'success',
      isTunRunning
        ? `已添加「${preset.name}」，点击「应用最新规则重载」后立即生效`
        : `已添加「${preset.name}」规则`
    );
  };

  const handleImportFromProxiedApp = async (appItem: ProxiedAppProfile) => {
    const exeName = normalizeProcessName(appItem.exePath);
    const normalizedPath = appItem.exePath.trim().replace(/\//g, '\\');
    const lastSep = normalizedPath.lastIndexOf('\\');
    const parentDir = lastSep > 2 ? normalizedPath.slice(0, lastSep) : '';

    const newRule: ProcessTunRule = {
      id: `tun-rule-app-${Date.now()}`,
      name: appItem.name,
      enabled: true,
      processNames: exeName ? [exeName] : [],
      directoryPaths: parentDir ? [parentDir] : [],
      pathRegexes: [],
      description: '从定向应用启动列表一键导入（含程序目录子进程接管）',
    };

    await updateTunPrefs({ rules: [...rules, newRule] });
    onNotify(
      'success',
      isTunRunning
        ? `已将「${appItem.name}」导入透明代理规则，点击「应用最新规则重载」立即生效`
        : `已将「${appItem.name}」导入透明代理规则`
    );
  };

  const handlePickExeForDraft = async () => {
    if (!editingDraft) return;
    const picked = await window.relayApi.selectFile('选择需要走透明代理的可执行文件 (.exe)', [
      { name: '应用程序', extensions: ['exe'] },
    ]);
    if (!picked) return;

    const exeName = normalizeProcessName(picked);
    const normalizedPath = picked.trim().replace(/\//g, '\\');
    const lastSep = normalizedPath.lastIndexOf('\\');
    const parentDir = lastSep > 2 ? normalizedPath.slice(0, lastSep) : '';

    const existingNames = splitRuleTokens(editingDraft.processNamesText);
    const nextNames =
      exeName && !existingNames.some((n) => n.toLowerCase() === exeName.toLowerCase())
        ? [...existingNames, exeName]
        : existingNames;

    const existingDirs = editingDraft.directoryPathsText
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    const nextDirs =
      includeParentDirOnPickExe &&
      parentDir &&
      !existingDirs.some((d) => d.toLowerCase() === parentDir.toLowerCase())
        ? [...existingDirs, parentDir]
        : existingDirs;

    setEditingDraft({
      ...editingDraft,
      name: editingDraft.name.trim() ? editingDraft.name : exeName.replace(/\.exe$/i, ''),
      processNamesText: nextNames.join('\n'),
      directoryPathsText: nextDirs.join('\n'),
    });
  };

  const handlePickDirForDraft = async () => {
    if (!editingDraft) return;
    const dir = await window.relayApi.selectDirectory('选择需要整目录接管的程序文件夹');
    if (!dir) return;

    const existingDirs = editingDraft.directoryPathsText
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    const nextDirs = !existingDirs.some((d) => d.toLowerCase() === dir.toLowerCase())
      ? [...existingDirs, dir]
      : existingDirs;

    const folderName = dir.replace(/\//g, '\\').replace(/\\+$/, '').split('\\').pop() || '';
    setEditingDraft({
      ...editingDraft,
      name: editingDraft.name.trim() ? editingDraft.name : folderName,
      directoryPathsText: nextDirs.join('\n'),
    });
  };

  const handleSaveDraft = async () => {
    if (!editingDraft) return;
    const processNames = Array.from(
      new Set(
        splitRuleTokens(editingDraft.processNamesText)
          .map(normalizeProcessName)
          .filter(Boolean)
      )
    );
    const directoryPaths = Array.from(
      new Set(
        editingDraft.directoryPathsText
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter(Boolean)
      )
    );
    const pathRegexes = Array.from(
      new Set(
        editingDraft.pathRegexesText
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter(Boolean)
      )
    );

    if (processNames.length === 0 && directoryPaths.length === 0 && pathRegexes.length === 0) {
      onNotify('warn', '请至少填写一个进程名（如 App.exe）或选择一个程序目录');
      return;
    }

    const cleanName =
      editingDraft.name.trim() ||
      (processNames[0] ? processNames[0].replace(/\.exe$/i, '') : '自定义应用规则');

    const nextRule: ProcessTunRule = {
      id: editingDraft.id,
      name: cleanName,
      description: editingDraft.description.trim() || undefined,
      enabled: editingDraft.enabled,
      processNames,
      directoryPaths,
      pathRegexes,
      presetId: editingDraft.presetId,
    };

    const nextRules = editingDraft.isNew
      ? [...rules, nextRule]
      : rules.map((r) => (r.id === nextRule.id ? nextRule : r));

    await updateTunPrefs({ rules: nextRules });
    setEditingDraft(null);
    onNotify(
      'success',
      isTunRunning
        ? `已保存规则「${cleanName}」，点击「应用最新规则重载」立即生效`
        : `已保存规则「${cleanName}」`
    );
  };

  const unaddedPresets = BUILTIN_PROCESS_TUN_PRESETS.filter(
    (p) => !rules.some((r) => r.presetId === p.id)
  );

  const importableProxiedApps = (settings.proxiedApps ?? []).filter((appItem) => {
    const exeLower = normalizeProcessName(appItem.exePath).toLowerCase();
    if (!exeLower) return false;
    return !rules.some((r) =>
      (r.processNames ?? []).some((n) => n.toLowerCase() === exeLower)
    );
  });

  const statusBadge = {
    stopped: { variant: 'neutral' as const, label: '未开启（全部直连）' },
    starting: { variant: 'warn' as const, label: '正在创建虚拟网卡...' },
    running: { variant: 'success' as const, label: '透明分流运行中' },
    error: { variant: 'danger' as const, label: '启动异常' },
  }[processTunStatus.state];

  return (
    <div className="stack-md">
      <div className="page-header">
        <div>
          <h1 className="page-title">进程级透明代理（sing-box 分应用 TUN）</h1>
          <p className="page-desc">
            彻底免系统代理、免应用内配置：在虚拟网卡层仅接管下方已启用规则中的程序及其子进程，系统其余所有软件 100% 直连不受影响
          </p>
        </div>
        <button
          type="button"
          className="btn btn-sm btn-ghost"
          onClick={() => setShowGuide((v) => !v)}
        >
          {showGuide ? '收起使用指引' : '展开使用指引'}
        </button>
      </div>

      {/* Clear 3-Step Usage Guide */}
      {showGuide && (
        <div className="card stack-sm">
          <div className="row-between">
            <h3 className="card-title">
              <IconShield size={17} />
              3 步快速上手（为什么能彻底解决 Antigravity 插件/子进程不走代理？）
            </h3>
            <StatusBadge variant="accent" dot={false} label="不影响系统其他软件" />
          </div>
          <p style={{ fontSize: 13, color: 'var(--text-secondary)', margin: 0, lineHeight: 1.6 }}>
            像 <strong>Antigravity</strong> 的 <code>gdrive</code> / <code>gh</code> 插件代理、Go 语言服务或原生客户端子进程会直接发起底层 Socket 连接，完全忽略 <code>HTTP_PROXY</code> 环境变量。
            开启进程级透明代理后，<code>sing-box</code> 会在虚拟网卡层按<strong>进程名 + 程序目录</strong>精准识别流量并转发到本软件本地端口，<strong>所有未命中的程序默认全部直连</strong>，且自动排除局域网与 <code>127.0.0.1</code> 回环。
          </p>
          <div className="grid-3">
            <div className="metric-tile">
              <div className="metric-label">第 1 步 · 准备环境</div>
              <div style={{ fontSize: 13, fontWeight: 600, marginTop: 4 }}>
                安装 sing-box + 管理员运行
              </div>
              <div className="metric-sub" style={{ marginTop: 4 }}>
                点击下方一键下载或离线导入官方 <code>sing-box.exe/.zip</code>，并以管理员身份运行（创建虚拟网卡所需）。
              </div>
            </div>
            <div className="metric-tile">
              <div className="metric-label">第 2 步 · 勾选或添加程序</div>
              <div style={{ fontSize: 13, fontWeight: 600, marginTop: 4 }}>
                已默认预置 Antigravity 规则
              </div>
              <div className="metric-sub" style={{ marginTop: 4 }}>
                默认已涵盖 Antigravity 及 <code>gdrive/gh</code> 子进程；未来随时可一键添加 Cursor、VS Code 或任意自定义 <code>.exe</code> / 目录。
              </div>
            </div>
            <div className="metric-tile">
              <div className="metric-label">第 3 步 · 启动并正常打开软件</div>
              <div style={{ fontSize: 13, fontWeight: 600, marginTop: 4 }}>
                先连隧道 → 开透明代理 → 直接开软件
              </div>
              <div className="metric-sub" style={{ marginTop: 4 }}>
                开启后<strong>直接双击打开目标软件即可</strong>，无需再配系统代理或环境变量；断开隧道/退出本软件时会自动清理网卡。
              </div>
            </div>
          </div>
          <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            注意：请勿与 Clash / v2rayN 等其他软件的 TUN 模式同时开启，以免路由表冲突；如某个冷门子进程仍未走代理，编辑规则将其所在目录加入「目录路径匹配」即可自动覆盖整目录。
          </div>
        </div>
      )}

      {/* Primary Control & Live Status Card */}
      <div className="card stack-sm">
        <div className="row-between" style={{ flexWrap: 'wrap', gap: 12 }}>
          <div className="stack-sm" style={{ gap: 4 }}>
            <div className="row-wrap" style={{ gap: 10 }}>
              <StatusBadge variant={statusBadge.variant} label={statusBadge.label} />
              <span className="mono" style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
                虚拟网卡：{processTunStatus.interfaceName}
              </span>
              {isTunRunning && processTunStatus.pid && (
                <span className="mono" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                  PID {processTunStatus.pid}
                </span>
              )}
            </div>
            <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
              上游出口：
              <span className="mono">127.0.0.1:{proxyTarget.localPort}</span>（
              {proxyTarget.mode === 'localForward'
                ? 'HTTP 本地转发'
                : tunnelStatus.activeEngine === 'hysteria2' && !tunnelStatus.fallbackActive
                ? 'QUIC / Hysteria 2 SOCKS5'
                : 'OpenSSH SOCKS5'}
              ） · 已启用 <strong>{effectiveMatchers.activeRuleCount}</strong> 条规则（
              {effectiveMatchers.processNames.length} 个进程名 +{' '}
              {effectiveMatchers.pathRegexes.length} 条目录/正则）
            </div>
          </div>

          <div className="row-wrap" style={{ gap: 8 }}>
            {configPendingReload && (
              <button
                className="btn btn-primary"
                onClick={handleReloadTun}
                disabled={busy}
              >
                <IconRefresh size={15} />
                应用最新规则重载
              </button>
            )}
            <button
              className={`btn ${isTunRunning ? 'btn-danger' : 'btn-primary'}`}
              onClick={handleToggleTun}
              disabled={busy || (!isTunRunning && (needsAdmin || !singBoxReady || !isTunnelConnected))}
            >
              <IconPower size={15} />
              {busy
                ? '处理中...'
                : isTunRunning
                ? '停止透明代理'
                : '开启进程级透明代理'}
            </button>
            <button className="btn btn-sm" onClick={handlePreviewConfig}>
              预览配置 JSON
            </button>
          </div>
        </div>

        {/* Actionable Prerequisite Alerts */}
        {needsAdmin && (
          <div className="callout callout-warn row-between" style={{ gap: 12 }}>
            <span>
              <strong>需要管理员权限：</strong>Windows 创建虚拟网卡（Wintun）需要以管理员身份运行本软件（仅用于本机分应用透明分流，不修改系统代理）。
            </span>
            <button
              className="btn btn-sm btn-primary"
              style={{ flexShrink: 0 }}
              onClick={handleRelaunchAdminClientA}
            >
              以管理员身份重启
            </button>
          </div>
        )}

        {!singBoxReady && (
          <div className="callout row-between" style={{ gap: 12 }}>
            <span>
              <strong>尚未安装 sing-box 内核：</strong>点击右侧按钮一键下载官方发布包，或导入已下载的 <code>sing-box.exe</code> / <code>.zip</code>。
            </span>
            <div className="row-wrap" style={{ gap: 6, flexShrink: 0 }}>
              <button
                className="btn btn-sm btn-primary"
                onClick={handleDownloadSingBox}
                disabled={binaryBusy}
              >
                {binaryBusy ? '下载中...' : '一键下载 sing-box'}
              </button>
              <button
                className="btn btn-sm"
                onClick={handleImportSingBox}
                disabled={binaryBusy}
              >
                导入本地文件
              </button>
            </div>
          </div>
        )}

        {!isTunnelConnected && !isTunRunning && (
          <div className="callout row-between" style={{ gap: 12 }}>
            <span>
              <strong>主隧道尚未连接：</strong>请先连接中转隧道确保本地代理端口 <code>127.0.0.1:{proxyTarget.localPort}</code> 就绪，再开启透明代理。
            </span>
            <button
              className="btn btn-sm btn-primary"
              style={{ flexShrink: 0 }}
              onClick={handleStartTunnelFirst}
              disabled={busy}
            >
              {activeNode ? `立即连接 (${activeNode.name})` : '去添加节点'}
            </button>
          </div>
        )}

        {processTunStatus.lastError && (
          <div className="callout callout-danger stack-sm" style={{ gap: 4 }}>
            <div>
              <strong>运行异常：</strong>
              {processTunStatus.lastError}
            </div>
            {processTunStatus.diagnosticHint && (
              <div style={{ fontSize: 12.5 }}>{processTunStatus.diagnosticHint}</div>
            )}
          </div>
        )}
      </div>

      {/* Per-Application Process Rules Card */}
      <div className="card stack-sm">
        <div className="card-header" style={{ marginBottom: 4 }}>
          <div>
            <h3 className="card-title">分应用透明代理规则（白名单接管，其余全部直连）</h3>
            <p className="card-subtitle">
              仅勾选启用的规则会走中转隧道；支持同时匹配进程名与整个安装/插件目录，轻松覆盖任意新程序及其所有子进程
            </p>
          </div>
          <button
            className="btn btn-primary"
            onClick={() => {
              setShowRegexField(false);
              setEditingDraft(createEmptyDraft());
            }}
          >
            + 添加自定义应用
          </button>
        </div>

        {rules.length > 0 ? (
          <div className="stack-sm">
            {rules.map((rule) => (
              <div
                key={rule.id}
                className="node-card"
                style={{ opacity: rule.enabled ? 1 : 0.65 }}
              >
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div className="row-wrap" style={{ gap: 8, marginBottom: 6 }}>
                    <label
                      className="checkbox-row"
                      style={{ margin: 0, gap: 6, cursor: 'pointer' }}
                    >
                      <input
                        type="checkbox"
                        checked={rule.enabled}
                        onChange={(e) => handleToggleRule(rule.id, e.target.checked)}
                      />
                      <strong style={{ fontSize: 14.5 }}>{rule.name}</strong>
                    </label>
                    <StatusBadge
                      variant={rule.enabled ? 'success' : 'neutral'}
                      dot={false}
                      label={rule.enabled ? '已启用' : '已停用'}
                    />
                    {rule.presetId && (
                      <StatusBadge variant="accent" dot={false} label="官方预设" />
                    )}
                  </div>

                  {rule.description && (
                    <div
                      style={{
                        fontSize: 12.5,
                        color: 'var(--text-secondary)',
                        marginBottom: 6,
                      }}
                    >
                      {rule.description}
                    </div>
                  )}

                  <div className="row-wrap" style={{ gap: 6, fontSize: 11.5 }}>
                    {(rule.processNames ?? []).map((p) => (
                      <span
                        key={p}
                        className="mono"
                        style={{
                          padding: '2px 7px',
                          borderRadius: 6,
                          background: 'var(--bg-subtle)',
                          border: '1px solid var(--border)',
                          color: 'var(--text-primary)',
                        }}
                      >
                        进程: {p}
                      </span>
                    ))}
                    {(rule.directoryPaths ?? []).map((d) => (
                      <span
                        key={d}
                        className="mono"
                        style={{
                          padding: '2px 7px',
                          borderRadius: 6,
                          background: 'var(--bg-subtle)',
                          border: '1px solid var(--border)',
                          color: 'var(--accent)',
                        }}
                      >
                        目录: {d}
                      </span>
                    ))}
                    {(rule.pathRegexes ?? []).map((rx) => (
                      <span
                        key={rx}
                        className="mono"
                        style={{
                          padding: '2px 7px',
                          borderRadius: 6,
                          background: 'var(--bg-subtle)',
                          border: '1px solid var(--border)',
                          color: 'var(--text-secondary)',
                        }}
                      >
                        路径正则: {rx}
                      </span>
                    ))}
                  </div>
                </div>

                <div className="row-wrap" style={{ flexShrink: 0, gap: 6 }}>
                  <button
                    className="btn btn-sm"
                    onClick={() => {
                      setShowRegexField((rule.pathRegexes ?? []).length > 0);
                      setEditingDraft(ruleToDraft(rule));
                    }}
                  >
                    编辑
                  </button>
                  <button
                    className="btn btn-sm btn-ghost"
                    style={{ color: 'var(--danger)' }}
                    onClick={() => handleDeleteRule(rule.id)}
                  >
                    移除
                  </button>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <div className="callout">
            当前没有任何规则。点击上方「+ 添加自定义应用」或直接点击下方常用应用预设一键添加。
          </div>
        )}

        {/* Quick-Add Built-in Presets */}
        {unaddedPresets.length > 0 && (
          <div className="row-wrap" style={{ gap: 6, marginTop: 4 }}>
            <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>
              常用应用预设（一键添加）：
            </span>
            {unaddedPresets.map((preset) => (
              <button
                key={preset.id}
                type="button"
                className="btn btn-sm"
                onClick={() => handleQuickAddPreset(preset)}
              >
                + {preset.name.split('（')[0]}
              </button>
            ))}
          </div>
        )}

        {/* Quick-Import from Existing Per-App Launcher */}
        {importableProxiedApps.length > 0 && (
          <div className="row-wrap" style={{ gap: 6, marginTop: 2 }}>
            <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>
              从「定向应用启动」导入（自动含所在目录）：
            </span>
            {importableProxiedApps.map((appItem) => (
              <button
                key={appItem.id}
                type="button"
                className="btn btn-sm"
                onClick={() => handleImportFromProxiedApp(appItem)}
              >
                + {appItem.name}
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Kernel & Advanced Settings Row */}
      <div className="grid-2">
        {/* sing-box Kernel Management */}
        <div className="card stack-sm">
          <div className="row-between">
            <h3 className="card-title">sing-box 开源内核</h3>
            <StatusBadge
              variant={singBoxReady ? 'success' : 'neutral'}
              label={
                singBoxReady
                  ? `已就绪 (v${envInfo?.singBoxClient?.version ?? 'latest'})`
                  : '未安装'
              }
            />
          </div>
          <div
            className="mono"
            style={{ fontSize: 11.5, color: 'var(--text-secondary)', wordBreak: 'break-all' }}
          >
            {envInfo?.singBoxClient?.path || '自动托管目录'}
          </div>
          <div className="row-wrap" style={{ gap: 6 }}>
            <button
              className={`btn btn-sm ${singBoxReady ? '' : 'btn-primary'}`}
              onClick={handleDownloadSingBox}
              disabled={binaryBusy}
            >
              {binaryBusy
                ? '下载中...'
                : singBoxReady
                ? '重新下载最新版'
                : '一键下载 sing-box'}
            </button>
            <button
              className="btn btn-sm"
              onClick={handleImportSingBox}
              disabled={binaryBusy}
            >
              导入本地 .exe / .zip
            </button>
            <button
              className="btn btn-sm btn-ghost"
              onClick={() =>
                window.relayApi.openExternal('https://github.com/SagerNet/sing-box/releases')
              }
            >
              官方 Releases
            </button>
          </div>
        </div>

        {/* Advanced Routing & DNS Preferences */}
        <div className="card stack-sm">
          <div className="row-between">
            <h3 className="card-title">
              <IconWrench size={15} />
              DNS 与协议策略
            </h3>
            <button
              type="button"
              className="btn btn-sm btn-ghost"
              onClick={() => setShowAdvanced((v) => !v)}
            >
              {showAdvanced ? '收起' : '展开设置'}
            </button>
          </div>
          <div style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
            被接管进程通过隧道内 TCP DNS（<code>{tunPrefs.remoteDnsServer || DEFAULT_REMOTE_DNS_SERVER}:53</code>）防污染解析；默认使用纯 IPv4 虚拟网卡以避免无 IPv6 环境下未代理浏览器访问双栈站点重置，其余所有进程继续本机直连。
          </div>

          {showAdvanced && (
            <div className="stack-sm" style={{ marginTop: 4 }}>
              <div className="grid-2">
                <div className="field">
                  <label className="field-label">DNS 与 IPv6 虚拟网卡策略</label>
                  <select
                    className="select"
                    value={tunPrefs.dnsStrategy}
                    onChange={(e) =>
                      updateTunPrefs({
                        dnsStrategy: e.target.value as ProcessTunDnsStrategy,
                      })
                    }
                  >
                    <option value="prefer_ipv4">优先 IPv4 · 纯 IPv4 虚拟网卡（推荐）</option>
                    <option value="ipv4_only">仅 IPv4 · 纯 IPv4 虚拟网卡（弱网最稳）</option>
                    <option value="prefer_ipv6">优先 IPv6 · 双栈虚拟网卡（需物理网络支持 IPv6）</option>
                  </select>
                </div>
                <div className="field">
                  <label className="field-label">隧道内远端 TCP DNS</label>
                  <input
                    className="input mono"
                    value={tunPrefs.remoteDnsServer}
                    placeholder="1.1.1.1"
                    onChange={(e) =>
                      updateTunPrefs({ remoteDnsServer: e.target.value })
                    }
                  />
                </div>
              </div>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={tunPrefs.blockQuicOnSsh !== false}
                  onChange={(e) => updateTunPrefs({ blockQuicOnSsh: e.target.checked })}
                />
                <span>
                  OpenSSH 模式下拦截被接管进程的 UDP/443 (QUIC)，使其零延迟回退 TCP（Hysteria 2 模式自动放行）
                </span>
              </label>
            </div>
          )}
        </div>
      </div>

      {/* Add / Edit Rule Modal */}
      {editingDraft && (
        <Modal
          open
          title={editingDraft.isNew ? '添加透明代理应用规则' : `编辑规则 · ${editingDraft.name}`}
          onClose={() => setEditingDraft(null)}
          footer={
            <>
              <button className="btn" onClick={() => setEditingDraft(null)}>
                取消
              </button>
              <button className="btn btn-primary" onClick={handleSaveDraft}>
                <IconCheck size={15} />
                保存规则
              </button>
            </>
          }
        >
          <div className="stack-sm">
            <div className="field">
              <label className="field-label">规则名称</label>
              <input
                className="input"
                placeholder="例如：Antigravity / Cursor / 我的工作软件"
                value={editingDraft.name}
                onChange={(e) => setEditingDraft({ ...editingDraft, name: e.target.value })}
              />
            </div>

            <div className="field">
              <label className="field-label">快捷定位程序或目录（推荐，无需手写正则）</label>
              <div className="row-wrap" style={{ gap: 8 }}>
                <button
                  type="button"
                  className="btn btn-sm btn-primary"
                  onClick={handlePickExeForDraft}
                >
                  选择程序 (.exe)
                </button>
                <button
                  type="button"
                  className="btn btn-sm"
                  onClick={handlePickDirForDraft}
                >
                  选择整个程序目录
                </button>
              </div>
              <label className="checkbox-row" style={{ marginTop: 6 }}>
                <input
                  type="checkbox"
                  checked={includeParentDirOnPickExe}
                  onChange={(e) => setIncludeParentDirOnPickExe(e.target.checked)}
                />
                <span style={{ fontSize: 12 }}>
                  选择 .exe 时自动把所在安装目录加入目录匹配（推荐：一并接管该软件拉起的所有同目录子进程）
                </span>
              </label>
            </div>

            <div className="field">
              <label className="field-label">
                进程名列表（每行或逗号/分号分隔，如 <code>Antigravity.exe</code>）
              </label>
              <textarea
                className="textarea mono"
                rows={4}
                placeholder={'Antigravity.exe\ngdrive.exe\ngh.exe'}
                value={editingDraft.processNamesText}
                onChange={(e) =>
                  setEditingDraft({ ...editingDraft, processNamesText: e.target.value })
                }
              />
            </div>

            <div className="field">
              <label className="field-label">
                程序目录匹配（每行一个目录，自动匹配该目录下所有可执行文件与子进程）
              </label>
              <textarea
                className="textarea mono"
                rows={3}
                placeholder={'C:\\Users\\你的用户名\\AppData\\Local\\Programs\\Antigravity'}
                value={editingDraft.directoryPathsText}
                onChange={(e) =>
                  setEditingDraft({ ...editingDraft, directoryPathsText: e.target.value })
                }
              />
            </div>

            <div>
              <button
                type="button"
                className="btn btn-sm btn-ghost"
                onClick={() => setShowRegexField((v) => !v)}
              >
                {showRegexField ? '隐藏高级路径正则' : '展开高级：自定义路径正则 (process_path_regex)'}
              </button>
            </div>

            {showRegexField && (
              <div className="field">
                <label className="field-label">
                  高级路径正则（Go RE2 语法，每行一条，例如 <code>{'(?i)\\\\\\.gemini\\\\'}</code>）
                </label>
                <textarea
                  className="textarea mono"
                  rows={3}
                  value={editingDraft.pathRegexesText}
                  onChange={(e) =>
                    setEditingDraft({ ...editingDraft, pathRegexesText: e.target.value })
                  }
                />
              </div>
            )}

            <div className="field">
              <label className="field-label">备注说明（可选）</label>
              <input
                className="input"
                placeholder="例如：含本地语言服务与插件 CLI"
                value={editingDraft.description}
                onChange={(e) =>
                  setEditingDraft({ ...editingDraft, description: e.target.value })
                }
              />
            </div>

            <label className="checkbox-row">
              <input
                type="checkbox"
                checked={editingDraft.enabled}
                onChange={(e) =>
                  setEditingDraft({ ...editingDraft, enabled: e.target.checked })
                }
              />
              <span>启用此规则</span>
            </label>
          </div>
        </Modal>
      )}

      {/* Preview sing-box JSON Modal */}
      {previewJson !== null && (
        <Modal
          open
          title="sing-box 进程级透明代理配置预览（只读）"
          onClose={() => setPreviewJson(null)}
          footer={
            <>
              <button
                className="btn"
                onClick={async () => {
                  await window.relayApi.copyText(previewJson);
                  onNotify('success', '已复制 sing-box 配置 JSON');
                }}
              >
                <IconCopy size={14} />
                复制 JSON
              </button>
              <button className="btn btn-primary" onClick={() => setPreviewJson(null)}>
                关闭
              </button>
            </>
          }
        >
          <pre
            className="mono"
            style={{
              maxHeight: 420,
              overflow: 'auto',
              padding: 12,
              borderRadius: 8,
              background: 'var(--bg-subtle)',
              border: '1px solid var(--border)',
              fontSize: 11.5,
              lineHeight: 1.5,
              margin: 0,
            }}
          >
            {previewJson}
          </pre>
        </Modal>
      )}
    </div>
  );
};
