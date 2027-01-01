import React, { useMemo, useState } from 'react';
import {
  BUILTIN_PROCESS_TUN_PRESETS,
  collectEffectiveProcessMatchers,
  discoveryEntries,
  isDefaultEntry,
  tunFingerprint,
  createRuleFromPreset,
  DEFAULT_REMOTE_DNS_SERVER,
  normalizeProcessName,
  relatedAppRule,
  CHATGPT_STORE_PATH,
  CODEX_STORE_PATH,
  executablePattern,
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
  RelatedApp,
  ProxiedAppProfile,
  TunnelStatus,
} from '../../../shared/types';
import {
  IconCheck,
  IconCopy,
  IconWrench,
} from '../../components/Icons';
import { ProxyTargets } from './ProxyTargets';
import { PROXY_TARGETS, targetRule } from '../../../shared/proxyTargets';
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
  followChildren?: boolean;
}

function createEmptyDraft(): RuleEditorDraft {
  return {
    id: `tun-rule-${Date.now()}`,
    isNew: true,
    followChildren: true,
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
    followChildren: rule.followChildren,
  };
}

const discoveryLabels = {
  starting: '正在检查已有进程',
  watching: '监听中',
  polling: '定期扫描中',
  retrying: '监听中断，正在重试',
  error: '更新异常，正在重试',
};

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
  const [stopping, setStopping] = useState(false);
  const [discovering, setDiscovering] = useState(false);
  const [related, setRelated] = useState<RelatedApp[]>([]);
  const [discoveryMessage, setDiscoveryMessage] = useState('');
  const handleDiscovery = async () => {
    setDiscovering(true);
    setRelated([]);
    setDiscoveryMessage('');
    try {
      const result = await window.relayApi.discoverRelatedApps();
      setRelated(result.data ?? []);
      setDiscoveryMessage(result.message);
    } catch {
      setDiscoveryMessage('无法完成识别，请稍后重试。');
    } finally {
      setDiscovering(false);
    }
  };
  const [checkingLogin, setCheckingLogin] = useState(false);
  const [loginCheck, setLoginCheck] = useState<{ startedAt: number | null; message: string } | null>(null);
  const handleLoginCheck = async () => {
    setCheckingLogin(true);
    const { startedAt } = processTunStatus;
    try {
      const { message } = await window.relayApi.inspectLogin();
      setLoginCheck({ startedAt, message });
    } catch {
      setLoginCheck({ startedAt, message: '无法完成检查，请稍后重试。' });
    } finally {
      setCheckingLogin(false);
    }
  };
  const [binaryBusy, setBinaryBusy] = useState(false);
  const [view, setView] = useState<'selected' | 'system' | 'launch'>(processTunStatus.scope ?? 'selected');
  const scope = view === 'system' ? 'system' : 'selected';
  const launching = view === 'launch';
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [editingDraft, setEditingDraft] = useState<RuleEditorDraft | null>(null);
  const [includeParentDirOnPickExe, setIncludeParentDirOnPickExe] = useState(false);
  const [showRegexField, setShowRegexField] = useState(false);
  const [previewJson, setPreviewJson] = useState<string | null>(null);

  const tunPrefs = settings.processTun;
  const rules = tunPrefs.rules ?? [];

  const effectiveMatchers = useMemo(() => collectEffectiveProcessMatchers(rules), [rules]);
  const { discovery } = processTunStatus;
  const entries = discoveryEntries(rules);
  const isTunRunning =
    processTunStatus.state === 'running' || processTunStatus.state === 'starting';
  const isTunnelConnected = tunnelStatus.state === 'connected';
  const needsAdmin = Boolean(envInfo?.isWindows && !envInfo.isAdmin);
  const singBoxReady = Boolean(envInfo?.singBoxClient?.installed);
  const configPendingReload = Boolean(
    processTunStatus.state === 'running' && processTunStatus.appliedFingerprint !== tunFingerprint({ ...tunPrefs, scope })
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
    if (isTunRunning) {
      setStopping(true);
      try {
        const res = await window.relayApi.stopProcessTun();
        onNotify(res.ok ? 'info' : 'error', res.message);
      } finally {
        setStopping(false);
      }
      return;
    }
    setBusy(true);
    try {
      const res = await window.relayApi.startProcessTun(tunnelStatus.nodeId ?? undefined, scope);
      if (!res.cancelled) onNotify(res.ok ? 'success' : 'error', res.message);
    } finally {
      setBusy(false);
    }
  };

  const handleReloadTun = async () => {
    setBusy(true);
    try {
      const res = await window.relayApi.reloadProcessTun(tunnelStatus.nodeId ?? undefined, scope);
      if (!res.cancelled) onNotify(res.ok ? 'success' : 'error', res.message);
    } finally {
      setBusy(false);
    }
  };

  const handlePreviewConfig = async () => {
    const res = await window.relayApi.previewProcessTunConfig(proxyTarget, { ...tunPrefs, scope });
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
      onNotify('info', '规则状态已变更，点击上方「应用更改」立即生效');
    }
  };

  const handleDeleteRule = async (ruleId: string) => {
    const nextRules = rules.filter((r) => r.id !== ruleId);
    await updateTunPrefs({ rules: nextRules });
    onNotify('info', '已移除该透明代理规则');
  };

  const addRelated = async (candidate: RelatedApp) => {
    setBusy(true);
    try {
      await updateTunPrefs({ rules: [...rules, relatedAppRule(candidate)] });
      onNotify('success', isTunRunning ? '已保存程序路径，点击「应用更改」生效' : '已保存程序路径');
    } finally {
      setBusy(false);
    }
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
        ? `已添加「${preset.name}」，点击「应用更改」后立即生效`
        : `已添加「${preset.name}」规则`
    );
  };

  const handleImportFromProxiedApp = async (appItem: ProxiedAppProfile) => {
    const exeName = normalizeProcessName(appItem.exePath);
    const newRule: ProcessTunRule = {
      id: `tun-rule-app-${Date.now()}`,
      name: appItem.name,
      enabled: true,
      processNames: exeName ? [exeName] : [],
      directoryPaths: [],
      followChildren: true,
      pathRegexes: [],
      description: '按入口进程名匹配，自动发现子进程',
    };

    await updateTunPrefs({ rules: [...rules, newRule] });
    onNotify(
      'success',
      isTunRunning
        ? `已将「${appItem.name}」导入透明代理规则，点击「应用更改」立即生效`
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
      followChildren: editingDraft.followChildren,
    };

    const nextRules = editingDraft.isNew
      ? [...rules, nextRule]
      : rules.map((r) => (r.id === nextRule.id ? nextRule : r));

    await updateTunPrefs({ rules: nextRules });
    setEditingDraft(null);
    onNotify(
      'success',
      isTunRunning
        ? `已保存规则「${cleanName}」，点击「应用更改」立即生效`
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

  const modes = { selected: '自动捕获', launch: '单独启动', system: '系统全局' } as const;
  const runningScope = processTunStatus.scope ?? 'selected';
  const switching = isTunRunning && runningScope !== scope;
  const starting = processTunStatus.state === 'starting';
  const locked = busy || starting || stopping;
  const empty = view === 'selected' && !effectiveMatchers.processNames.length && !effectiveMatchers.pathRegexes.length;
  const extra = rules.filter(rule => rule.enabled && !PROXY_TARGETS.some(t => targetRule(t, rules) === rule));

  return (
    <div className="stack-md">
      <div className="page-header">
        <h1 className="page-title">代理中心</h1>
        <StatusBadge variant={isTunnelConnected ? 'success' : 'neutral'}
          label={isTunnelConnected ? tunnelStatus.nodeName + ' · 127.0.0.1:' + tunnelStatus.localPort : '隧道未连接'} />
      </div>
      <div className="proxy-modes" role="group" aria-label="代理模式">
        {(['selected', 'launch', 'system'] as const).map(id =>
          <button key={id} aria-pressed={view === id} onClick={() => setView(id)}>{modes[id]}</button>)}
      </div>
      <section className="card stack-sm">
        <div className="row-between proxy-control">
          <div>
            <strong role="status">{isTunRunning
              ? modes[runningScope] + ' · ' + (starting ? processTunStatus.startupDetail || '启动中' : '运行中')
              : launching ? '选择启动入口' : '透明代理未开启'}</strong>
            <small>{launching ? (isTunRunning ? '先停止透明代理，再单独启动应用。' : '只为从这里启动的实例设置代理。')
              : view === 'system' ? '通过虚拟网卡代理整机公网流量。'
              : '从任意入口打开所选应用，自动跟踪子进程。'}</small>
          </div>
          <div className="row-wrap">
            {isTunRunning && <button className="btn btn-sm btn-danger" disabled={stopping || (busy && !starting)} onClick={handleToggleTun}>
              {stopping ? '正在停止' : starting ? '取消启动' : '停止透明代理'}
            </button>}
            {!launching && (!isTunRunning || configPendingReload || switching) &&
              <button className="btn btn-primary" disabled={locked || empty || !isTunnelConnected || needsAdmin || !singBoxReady}
                onClick={isTunRunning ? handleReloadTun : handleToggleTun}>
                {switching ? '切换到' + modes[scope] : isTunRunning ? '应用更改' : '开启' + modes[scope]}
              </button>}
          </div>
        </div>
        {empty && <small>{isTunRunning ? '没有选中目标。如需结束当前代理，请点击停止。' : '请至少选择一个目标。'}</small>}
        {view === 'selected' && isTunRunning && !switching && configPendingReload &&
          <small>规则已保存，应用更改后对新连接生效。</small>}
        {/* Actionable Prerequisite Alerts */}
        {!launching && needsAdmin && (
          <div className="callout callout-warn row-between" style={{ gap: 12 }}>
            <span>
              创建虚拟网卡需要管理员权限。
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

        {!launching && !singBoxReady && (
          <div className="callout row-between" style={{ gap: 12 }}>
            <span>
              需要安装 sing-box 内核。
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
              请先连接中转节点。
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

        {isTunRunning && !processTunStatus.lastError && processTunStatus.diagnosticHint && (
          <div className="callout callout-warn">{processTunStatus.diagnosticHint}</div>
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
        {view === 'system' ? <div className="callout callout-warn">
          开启后接管 IPv4 和 IPv6，保留本机、局域网、中转地址和隧道组件直连。退出或停止后恢复。
          {(tunnelStatus.activeEngine !== 'hysteria2' || tunnelStatus.fallbackActive || tunnelStatus.mode === 'localForward') &&
            '当前链路仅支持 TCP，公网 UDP 将被拒绝。'}
        </div> : <ProxyTargets launch={launching} prefs={tunPrefs} notify={onNotify}
          blocked={locked || (launching && (!isTunnelConnected || isTunRunning))}
          tools={() => onNavigate('tools')} update={updateTunPrefs} />}
        {view === 'selected' && extra.length > 0 &&
          <small>其他已选规则 · {extra.map(rule => rule.name).join('、')}</small>}
        {view === 'selected' && discovery && <div role="status" className="proxy-discovery">
          {discoveryLabels[discovery.state]} · {discovery.entries.length} 个入口 · 已发现 {discovery.children.length} 个子程序路径
        </div>}
        {launching && <small>使用启动参数和环境变量。忽略代理设置的程序请用自动捕获。切换端口后需重启应用。</small>}
      </section>
      {view === 'selected' && <>
      <details className="card proxy-details"><summary>规则管理与自定义应用 · 已选 {rules.filter(r => r.enabled).length} 条</summary>
      {/* Per-Application Process Rules Card */}
      <div className="card stack-sm">
        <div className="card-header" style={{ marginBottom: 4 }}>
          <div>
            <h3 className="card-title">应用规则</h3>
            <p className="card-subtitle">
              为入口规则开启「自动发现子进程」后，也会跟踪在其他目录启动的助手程序。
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
                    {rule.enabled && discoveryEntries([rule]).length > 0 && (
                      <StatusBadge variant="accent" dot={false} label="自动发现子进程" />
                    )}
                    {rule.presetId && BUILTIN_PROCESS_TUN_PRESETS.some(p => p.id === rule.presetId) && (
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
                title={preset.description}
                type="button"
                className="btn btn-sm"
                onClick={() => handleQuickAddPreset(preset)}
              >
                + {preset.id === 'codex' ? preset.name : preset.name.split('（')[0]}
              </button>
            ))}
          </div>
        )}

        {/* Quick-Import from Existing Per-App Launcher */}
        {importableProxiedApps.length > 0 && (
          <div className="row-wrap" style={{ gap: 6, marginTop: 2 }}>
            <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>
              从自定义启动器导入入口程序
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

      </details>
      <details className="card proxy-details"><summary>子进程与登录诊断</summary>
        <div className="stack-sm">
        {!discovery && !entries.length && <small>选中内置应用，或为自定义规则开启自动发现。</small>}
        {(discovery || entries.length > 0) && (
          <div className={discovery?.state === 'retrying' || discovery?.state === 'error'
            ? 'callout callout-warn' : 'callout callout-accent'}>
            <div className="row-between">
              <strong>自动发现子进程</strong>
              <span role="status">{discovery ? discoveryLabels[discovery.state] : '随透明代理启动'}</span>
            </div>
            <div style={{ marginTop: 6 }}>入口程序 · {(discovery?.entries ?? entries).join('、')}</div>
            {discovery && (
              <div style={{ marginTop: 4, overflowWrap: 'anywhere' }}>
                当前发现 {discovery.children.length} 个程序路径
                {discovery.children.length > 0 && ' · ' + discovery.children.join('、')}
              </div>
            )}
            <div style={{ marginTop: 6, fontSize: 12 }}>
              按完整路径自动更新新连接的分流，无需手动识别或重启代理。同路径的所有实例都会匹配。
              进程退出后自动移除临时路径，已手动保存的规则继续生效。
            </div>
          </div>
        )}

        {effectiveMatchers.processNames.some((name) => name.toLowerCase() === 'chatgpt.exe') && (
          <div className="callout">
            ChatGPT 桌面版会按常用服务域名转发。Windows DNS 服务对相关域名的查询也会使用隧道。
            开启后完全退出并重新打开 ChatGPT，发送一条新消息，在完整日志中查找「[ChatGPT] 选择代理」。
            <details style={{ marginTop: 8 }}>
              <summary style={{ cursor: 'pointer' }}>手动检查与固定助手路径（可选）</summary>
              <button type="button" className="btn btn-sm" disabled={discovering || busy} onClick={handleDiscovery}>
                {discovering ? '识别中…' : '识别关联程序'}
              </button>{' '}
              登录时可检查当前子进程和回调监听程序。仅添加你选中的路径，同一路径的其他实例也会生效。
              {discoveryMessage && <div role="status" style={{ marginTop: 6 }}>{discoveryMessage}</div>}
              {related.map(candidate => {
                const pattern = executablePattern(candidate.path).toLowerCase();
                const existing = rules.find(r => r.pathRegexes?.some(rx => rx.toLowerCase() === pattern));
                const matched = effectiveMatchers.processNames.some(n => n.toLowerCase() === candidate.name.toLowerCase())
                  || [CHATGPT_STORE_PATH, CODEX_STORE_PATH].some(rx =>
                    effectiveMatchers.pathRegexes.includes(rx) && new RegExp(rx.slice(4), 'i').test(candidate.path));
                return (
                  <div className="row-between" key={candidate.path} style={{ gap: 8, marginTop: 8 }}>
                    <div style={{ minWidth: 0, overflowWrap: 'anywhere' }}>
                      <strong>{candidate.name}</strong>
                      {candidate.listener && ' · 回调端口监听程序'}
                      {candidate.descendant && ' · ChatGPT 子进程'}
                      <div className="mono" style={{ fontSize: 12 }}>{candidate.path}</div>
                    </div>
                    <button type="button" className="btn btn-sm" style={{ flexShrink: 0 }}
                      disabled={busy || matched || !!existing} onClick={() => addRelated(candidate)}>
                      {matched ? '已有匹配规则' : existing ? (existing.enabled ? '已添加' : '已有停用规则') : '仅添加此路径'}
                    </button>
                  </div>
                );
              })}
            </details>
            {processTunStatus.state === 'running' && (
              <div style={{ marginTop: 8 }}>
                <button type="button" className="btn btn-sm" disabled={checkingLogin || busy} onClick={handleLoginCheck}>
                  {checkingLogin ? '检查中…' : '检查登录回调'}
                </button>{' '}
                在浏览器等待授权时检查本机 1455 和 1457 端口。仅读取监听程序信息，不读取登录内容。
                {!checkingLogin && loginCheck && loginCheck.startedAt === processTunStatus.startedAt && (
                  <div role="status" style={{ marginTop: 6 }}>
                    {loginCheck.message} 分流记录无法验证令牌交换是否成功。
                    <div>遇到 <code>invalid_state</code> 时，关闭旧授权页，从桌面版重新发起一次登录，并在同一浏览器个人资料内完成。</div>
                  </div>
                )}
              </div>
            )}
          </div>
        )}
        {effectiveMatchers.processNames.some((name) => name.toLowerCase() === 'codex.exe') && (
          <div className="callout">
            Codex 规则覆盖所有 <code>codex.exe</code> 实例，包括命令行和编辑器中的同名进程。
            规则生效后可在完整日志中搜索「[Codex]」。分流记录仅表示出口选择。
          </div>
        )}
        {effectiveMatchers.processNames.some((name) => name.toLowerCase() === 'msedge.exe') && (
          <div className="callout">
            Edge 规则覆盖所有 msedge.exe 窗口。开启后完整退出并重新打开 Edge，在完整日志中查找「[Edge] 选择代理」。
            常用 ChatGPT 域名会按域名转发，相关 Windows DNS 查询也会使用隧道。此规则不包含 WebView2。
          </div>
        )}
        </div>
      </details>
      </>}
      {!launching && <details className="card proxy-details"><summary>内核与网络设置</summary>
      <button className="btn btn-sm" style={{marginBottom: 12}} onClick={handlePreviewConfig}>预览配置 JSON</button>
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
            {view === 'system' ? '系统全局始终开启双栈，地址族策略只影响 DNS 解析。'
              : '默认仅接管 IPv4。如果应用直接连接 IPv6 地址，请选择双栈。'}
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
                    <option value="prefer_ipv4">优先 IPv4</option>
                    <option value="ipv4_only">仅解析 IPv4</option>
                    <option value="prefer_ipv6">优先 IPv6 · 双栈</option>
                  </select>
                </div>
                <div className="field">
                  <label className="field-label">隧道内远端 TCP DNS</label>
                  <input
                    className="input mono"
                    value={tunPrefs.remoteDnsServer}
                    placeholder={DEFAULT_REMOTE_DNS_SERVER}
                    onChange={(e) =>
                      updateTunPrefs({ remoteDnsServer: e.target.value })
                    }
                  />
                </div>
              </div>
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  disabled={view === 'system'}
                  checked={view === 'system' || tunPrefs.blockQuicOnSsh !== false}
                  onChange={(e) => updateTunPrefs({ blockQuicOnSsh: e.target.checked })}
                />
                <span>
                  仅 TCP 链路拦截 QUIC，促使应用回退到 TCP
                </span>
              </label>
            </div>
          )}
        </div>
      </div>

      </details>}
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
                  同时接管所在目录中的所有程序（共享目录请勿勾选）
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

            <div className="callout">
              <label className="checkbox-row">
                <input
                  type="checkbox"
                  checked={editingDraft.followChildren ?? splitRuleTokens(editingDraft.processNamesText)
                    .some(isDefaultEntry)}
                  disabled={!editingDraft.processNamesText.trim()}
                  onChange={e => setEditingDraft({ ...editingDraft, followChildren: e.target.checked })}
                />
                <strong>自动发现子进程</strong>
              </label>
              <div style={{ marginTop: 6 }}>
                {editingDraft.followChildren === undefined
                  ? '四个内置入口默认开启。'
                  : '开启后，上方列出的进程名都将作为入口。'}
                按进程树跟踪多级子程序，跳过系统程序、常见浏览器和共享运行时。仅目录或正则规则不作为入口。
              </div>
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
