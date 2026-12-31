import { ChildProcess, spawn } from 'child_process';
import { app } from 'electron';
import fs from 'fs';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import path from 'path';
import { decodeSshOutputChunk } from '../../shared/commandBuilders';
import { createLineSplitter, stripAnsi } from '../../shared/hysteriaLogParser';
import {
  buildSingBoxTunConfig,
  DEFAULT_PROCESS_TUN_INTERFACE,
  diagnoseSingBoxError,
  discoveryEntries,
  tunFingerprint,
} from '../../shared/singBoxConfig';
import type {
  ActionResult,
  ProcessTunTarget,
  ProcessTunPrefs,
  ProcessTunStatus,
} from '../../shared/types';
import { logger } from '../logger';
import { createAppRouteTrace } from './appRouteTrace';
import { ChildDiscovery, writeChildRules } from './childDiscovery';
import { LoginProbe } from './loginProbe';
import { checkRelayRoute } from './relayRoute';
import { inspectSingBoxBinary } from '../platform/binaryMgr';
import { checkIsAdmin } from '../platform/privilege';
import { execCmd, isLocalPortListening, IS_WINDOWS } from '../platform/shell';

const STARTUP_WAIT_TIMEOUT_MS = 10_000;

async function terminateProcessTree(child: ChildProcess | null): Promise<void> {
  if (!child || !child.pid) return;
  const pid = child.pid;
  try {
    if (IS_WINDOWS) {
      // Try polite termination first so sing-box can cleanly tear down Wintun routes
      await execCmd('taskkill', ['/T', '/PID', String(pid)], { timeoutMs: 2500 });
      await new Promise((r) => setTimeout(r, 250));
      if (child.exitCode === null) {
        await execCmd('taskkill', ['/F', '/T', '/PID', String(pid)], { timeoutMs: 4000 });
      }
    } else {
      child.kill('SIGTERM');
    }
  } catch {
    try {
      child.kill();
    } catch {
      // Ignore already exited
    }
  }
}

/**
 * Runs a single TUN in either application or system scope. Check pending
 * edits before stopping the live core or touching its dynamic path file.
 */
export class ProcessTunManager {
  private child: ChildProcess | null = null;
  private sessionEpoch = 0;
  private preflightId = 0;
  private listeners = new Set<(status: ProcessTunStatus) => void>();
  private recentOutput = '';
  private relayHost?: string;
  private appliedPrefs?: ProcessTunPrefs;

  // Transport changes must not activate edits the user hasn't applied.
  public getAppliedPrefs() { return this.appliedPrefs; }
  private loginProbe?: LoginProbe;
  private discovery?: ChildDiscovery;

  private get childrenFile() {
    return path.join(app.getPath('userData'), 'sing-box-children.json');
  }

  private stopDiscovery() {
    this.discovery?.stop();
    this.discovery = undefined;
    if (this.status.discovery) {
      try {
        writeChildRules(this.childrenFile, []);
      } catch {
        logger.warn('clientA', '[自动发现] 无法清空临时规则，下次启动时将重新初始化。');
      }
      this.emit({ discovery: undefined });
    }
  }

  public async inspectLogin(): Promise<ActionResult> {
    const probe = this.loginProbe;
    if (!probe || this.status.state !== 'running') {
      return { ok: false, message: '请先启用 ChatGPT 桌面版规则并开启进程级透明代理。' };
    }
    const result = await probe.inspect();
    if (this.loginProbe === probe) logger.info('clientA', '[登录诊断] ' + result.message);
    return result;
  }

  public getRelayHost(): string | undefined {
    return this.relayHost;
  }
  private status: ProcessTunStatus = {
    state: 'stopped',
    pid: null,
    startedAt: null,
    interfaceName: DEFAULT_PROCESS_TUN_INTERFACE,
    targetLocalPort: null,
    targetMode: null,
    targetEngine: null,
    activeRuleCount: 0,
    matchedProcessCount: 0,
    matchedPathRegexCount: 0,
    configPath: null,
    lastError: null,
    diagnosticHint: null,
  };

  private get configFilePath(): string {
    return path.join(app.getPath('userData'), 'sing-box-tun.json');
  }

  public getStatus(): ProcessTunStatus {
    return { ...this.status };
  }

  public isRunning(): boolean {
    return this.status.state === 'running' || this.status.state === 'starting';
  }

  public subscribe(listener: (status: ProcessTunStatus) => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private emit(patch: Partial<ProcessTunStatus>): void {
    this.status = {
      ...this.status,
      ...patch,
    };
    const snapshot = this.getStatus();
    for (const cb of this.listeners) {
      try {
        cb(snapshot);
      } catch {
        // Ignore subscriber errors
      }
    }
  }

  public previewConfig(
    node: ProcessTunTarget,
    prefs: ProcessTunPrefs,
    fallbackActive = false
  ): ActionResult<string> {
    try {
      const built = buildSingBoxTunConfig(node, prefs, { fallbackActive, childrenFile: this.childrenFile });
      return {
        ok: true,
        message: '配置预览已生成',
        data: built.configJson,
      };
    } catch (err) {
      return {
        ok: false,
        message: (err as Error).message,
      };
    }
  }

  public async start(
    node: ProcessTunTarget,
    prefs: ProcessTunPrefs,
    fallbackActive = false
  ): Promise<ActionResult<ProcessTunStatus>> {
    if (this.status.state === 'starting') {
      return { ok: false, message: '代理正在启动，请稍候。', data: this.getStatus() };
    }
    const request = ++this.preflightId;
    const before = this.sessionEpoch;
    const stale = () => before !== this.sessionEpoch || request !== this.preflightId;
    const cancelled = () => ({ ok: false, message: '透明代理启动已取消', data: this.getStatus() });
    const system = prefs.scope === 'system';
    const scope = system ? 'system' : 'selected';
    if (!this.isRunning()) this.emit({ state: 'starting', scope, lastError: null, diagnosticHint: null });
    const fail = (error: string, hint: string | null = null) => {
      if (stale()) return cancelled();
      const active = this.status.state === 'running';
      if (!active) this.emit({ state: 'error', lastError: error, diagnosticHint: hint });
      const message = (active ? '当前代理继续运行。' : '') + (hint || error);
      logger.error('clientA', error);
      return { ok: false, message, data: this.getStatus() };
    };

    if (IS_WINDOWS && !(await checkIsAdmin())) return fail('开启虚拟网卡需要管理员权限，请以管理员身份重启。');
    if (stale()) return cancelled();
    const bin = await inspectSingBoxBinary(prefs.customSingBoxPath);
    if (stale()) return cancelled();
    if (!bin.installed) return fail('请先下载或导入 sing-box 内核。');
    if (!(await isLocalPortListening(node.localPort))) return fail('隧道端口未监听，请检查连接。');
    if (stale()) return cancelled();

    const cfgPath = this.configFilePath;
    const pending = cfgPath + '.' + request + '.json';
    const entries = system ? [] : discoveryEntries(prefs.rules);
    let built: ReturnType<typeof buildSingBoxTunConfig>;
    const epoch = before + 1;
    try {
      const relayAddresses = node.host && !isIP(node.host.replace(/^\[|\]$/g, ''))
        ? (await lookup(node.host, { all: true })).map(item => item.address)
        : [];
      if (stale()) return cancelled();
      built = buildSingBoxTunConfig(node, prefs, { fallbackActive, childrenFile: this.childrenFile, relayAddresses });
      fs.mkdirSync(path.dirname(cfgPath), { recursive: true });
      if (entries.length && !this.discovery) writeChildRules(this.childrenFile, []);
      fs.writeFileSync(pending, built.configJson, 'utf8');
      const check = await execCmd(bin.path, ['check', '-c', pending], { timeoutMs: 8000 });
      if (stale()) return cancelled();
      if (check.code !== 0) {
        const detail = [check.stderr, check.stdout].join('\n').trim();
        return fail('sing-box 配置校验未通过 · ' + detail, diagnoseSingBoxError(detail));
      }
    } catch (error) {
      return fail((error as Error).message);
    } finally {
      try { fs.rmSync(pending, { force: true }); } catch { /* no live config is stored here */ }
    }

    // stop increments the session synchronously. A separate stop during
    // validation or teardown must never be followed by a delayed restart.
    await this.stop(true);
    if (epoch !== this.sessionEpoch || request !== this.preflightId) return cancelled();
    try {
      if (entries.length) writeChildRules(this.childrenFile, []);
      fs.writeFileSync(cfgPath, built.configJson, 'utf8');
    } catch (error) {
      const message = '无法保存代理配置 · ' + (error as Error).message;
      this.emit({ state: 'error', lastError: message });
      return { ok: false, message, data: this.getStatus() };
    }

    this.recentOutput = '';

    this.relayHost = node.host;
    this.appliedPrefs = prefs;
    this.emit({
      state: 'starting',
      scope,
      pid: null,
      startedAt: null,
      interfaceName: built.interfaceName,
      targetLocalPort: node.localPort,
      targetMode: node.mode,
      targetEngine: built.effectiveEngine,
      activeRuleCount: built.activeRuleCount,
      matchedProcessCount: built.matchedProcessNames.length,
      matchedPathRegexCount: built.matchedPathRegexes.length,
      configPath: cfgPath,
      lastError: null,
      diagnosticHint: null,
    });

    logger.info(
      'clientA',
      (system ? '正在启动系统全局代理' : '正在启动自动捕获 · ' + built.activeRuleCount + ' 条规则') +
        ' · sing-box v' + (bin.version ?? '?') + ' → 127.0.0.1:' + node.localPort
    );

    if (built.chatGptRouting) {
      logger.info('clientA', '[ChatGPT] 已启用桌面版域名转发。请完全退出并重新打开 ChatGPT，发送新消息验证连接。');
    }
    const matchCodexName = built.matchedProcessNames.some(n => n.toLowerCase() === 'codex.exe');
    if (built.codexRouting) {
      const scope = matchCodexName ? '所有同名实例' : '指定程序路径';
      logger.info('clientA', '[Codex] 已启用分流（' + scope + '）。新连接会自动标记出口。');
    }
    if (built.edgeRouting) {
      logger.info('clientA', '[Edge] 已启用 msedge.exe 分流。完整退出 Edge 后重新启动，检查新连接的出口。');
    }
    if (built.relayExclusion) {
      logger.info('clientA', `已将中转节点 ${built.relayExclusion} 写入 TUN 排除列表`);
    }

    let child: ChildProcess;
    try {
      child = spawn(bin.path, ['run', '-c', cfgPath], {
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
    } catch (err) {
      const msg = `拉起 sing-box 失败: ${(err as Error).message}`;
      logger.error('clientA', msg);
      this.emit({ state: 'error', lastError: msg, diagnosticHint: null });
      return { ok: false, message: msg, data: this.getStatus() };
    }

    this.child = child;
    this.emit({ pid: child.pid ?? null });

    const startOutcome = await new Promise<{ ok: boolean; errorMsg?: string }>((resolve) => {
      let settled = false;

      const finish = (res: { ok: boolean; errorMsg?: string }) => {
        if (settled) return;
        settled = true;
        clearTimeout(readyFallbackTimer);
        clearTimeout(hardTimeoutTimer);
        resolve(res);
      };

      this.loginProbe = built.chatGptRouting ? new LoginProbe() : undefined;
      const trace = createAppRouteTrace({
        edgeRouting: built.edgeRouting,
        chromeRouting: built.chromeRouting,
        antigravityRouting: built.antigravityRouting,
        chatGptRouting: built.chatGptRouting,
        codexRouting: built.codexRouting,
        matchCodexName,
        probe: this.loginProbe,
      });
      const handleTunLine = (rawLine: string) => {
        if (epoch !== this.sessionEpoch) return;
        const line = stripAnsi(rawLine).trim();
        if (!line) return;
        this.recentOutput = `${this.recentOutput}\n${line}`.slice(-4000);
        const route = trace(line);
        if (route) {
          const label = '[' + route.app + '] ' + (route.owner ? route.owner + ' ' : '');
          if (route.direct) logger.warn('clientA', label + '选择直连 → ' + route.target);
          else logger.info('clientA', label + '选择代理 → ' + route.target + '（本地端口 ' + node.localPort + '）');
        }
        const lower = line.toLowerCase();
        if (lower.includes('sing-box started')) {
          finish({ ok: true });
        }
        if (lower.includes('fatal')) {
          logger.error('clientA', `[sing-box] ${line}`);
        } else if (lower.includes('error')) {
          logger.warn('clientA', `[sing-box] ${line}`);
        }
      };
      const stdoutSplitter = createLineSplitter(handleTunLine);
      const stderrSplitter = createLineSplitter(handleTunLine);

      child.stdout?.on('data', (chunk: Buffer) => stdoutSplitter.push(decodeSshOutputChunk(chunk)));
      child.stderr?.on('data', (chunk: Buffer) => stderrSplitter.push(decodeSshOutputChunk(chunk)));

      child.once('error', (err) => {
        if (epoch !== this.sessionEpoch) return;
        finish({ ok: false, errorMsg: err.message });
      });

      child.once('exit', (code, signal) => {
        stdoutSplitter.flush();
        stderrSplitter.flush();
        if (epoch !== this.sessionEpoch) return;
        this.child = null;
        this.stopDiscovery();
        this.loginProbe?.clear();
        this.loginProbe = undefined;
        if (!settled) {
          finish({
            ok: false,
            errorMsg:
              this.recentOutput.trim() ||
              `sing-box 意外退出 (code=${code ?? 'null'}, signal=${signal ?? 'none'})`,
          });
          return;
        }
        // Crashed after running
        const hint = diagnoseSingBoxError(this.recentOutput);
        const msg = `进程级透明代理已意外退出 (code=${code ?? 'null'})`;
        logger.error('clientA', `${msg}${this.recentOutput ? `: ${this.recentOutput.slice(-300)}` : ''}`);
        this.emit({
          state: 'error',
          pid: null,
          startedAt: null,
          lastError: msg,
          diagnosticHint: hint,
        });
      });

      // If sing-box stays alive for 1.8s without emitting fatal error, treat as started
      const readyFallbackTimer = setTimeout(() => {
        if (epoch === this.sessionEpoch && child.exitCode === null) {
          finish({ ok: true });
        }
      }, 1800);

      const hardTimeoutTimer = setTimeout(() => {
        finish({ ok: false, errorMsg: 'sing-box 启动超时' });
      }, STARTUP_WAIT_TIMEOUT_MS);
    });

    if (epoch !== this.sessionEpoch) return cancelled();

    if (!startOutcome.ok) {
      await terminateProcessTree(this.child);
      if (epoch !== this.sessionEpoch) return cancelled();
      this.child = null;
      const errDetail = startOutcome.errorMsg || '未知错误';
      const hint = diagnoseSingBoxError(errDetail);
      const shortErr = errDetail.split(/\r?\n/).slice(-3).join(' | ');
      logger.error('clientA', `进程级透明代理启动失败: ${shortErr}`);
      this.emit({
        state: 'error',
        pid: null,
        startedAt: null,
        lastError: shortErr,
        diagnosticHint: hint,
      });
      return { ok: false, message: hint || `启动失败: ${shortErr}`, data: this.getStatus() };
    }

    if (this.child !== child || child.exitCode !== null) return cancelled();
    if (IS_WINDOWS && entries.length) {
      this.discovery = new ChildDiscovery(this.childrenFile, entries, discovery => {
        if (epoch !== this.sessionEpoch || this.child !== child) return;
        const { state, children } = discovery;
        this.emit({ discovery });
        if (state === 'error' || state === 'retrying') {
          logger.warn('clientA', '[自动发现] 更新异常，将自动重试。已有手动规则仍有效。');
        } else {
          const mode = state === 'polling' ? '定期扫描' : '监听启动事件';
          logger.info('clientA', '[自动发现] ' + mode + ' · 入口 ' + entries.join('、') +
            ' · 当前子程序 ' + (children.join('、') || '无'));
        }
      });
      this.discovery.start();
    }
    this.emit({
      ...(this.discovery ? { discovery: { state: 'starting' as const, entries, children: [] } } : {}),
      state: 'running',
      appliedFingerprint: tunFingerprint(prefs),
      startedAt: Date.now(),
      lastError: null,
      diagnosticHint: null,
    });
    if (IS_WINDOWS && built.relayExclusion) {
      void checkRelayRoute(built.relayExclusion, built.interfaceName).then((result) => {
        if (epoch !== this.sessionEpoch || this.child !== child) return;
        logger.add(result.warning ? 'warn' : 'info', 'clientA', result.message);
        if (result.warning) this.emit({ diagnosticHint: result.message });
      });
    }
    const label = system ? '系统全局代理' : '自动捕获';
    const detail = system ? '公网流量走隧道，本机、局域网和中转连接除外' : built.activeRuleCount + ' 条规则生效，未命中默认直连';
    logger.success('clientA', label + '已启动 · PID ' + child.pid + ' · 127.0.0.1:' + node.localPort + ' · ' + detail);
    return {
      ok: true,
      message: label + '已启动 · ' + detail,
      data: this.getStatus(),
    };
  }

  public async stop(silent = false): Promise<ActionResult<ProcessTunStatus>> {
    const epoch = ++this.sessionEpoch;
    this.stopDiscovery();
    this.appliedPrefs = undefined;
    this.loginProbe?.clear();
    this.loginProbe = undefined;
    const prev = this.child;
    this.child = null;
    const wasActive = this.status.state === 'running' || this.status.state === 'starting';

    await terminateProcessTree(prev);
    if (epoch !== this.sessionEpoch) return { ok: true, message: '旧会话已停止', data: this.getStatus() };

    this.emit({
      state: 'stopped',
      appliedFingerprint: undefined,
      scope: undefined,
      pid: null,
      startedAt: null,
      lastError: null,
      diagnosticHint: null,
    });

    if (!silent && wasActive) {
      logger.info('clientA', '已停止进程级透明代理（sing-box 虚拟网卡与分流路由已清理恢复）');
    }

    return {
      ok: true,
      message: '进程级透明代理已停止，虚拟网卡与系统路由已恢复',
      data: this.getStatus(),
    };
  }

  public async reload(
    node: ProcessTunTarget,
    prefs: ProcessTunPrefs,
    fallbackActive = false
  ): Promise<ActionResult<ProcessTunStatus>> {
    if (!this.isRunning()) {
      return { ok: true, message: '规则已保存（当前透明代理未启动）', data: this.getStatus() };
    }
    logger.info('clientA', '正在按最新规则/节点配置重载进程级透明代理...');
    return this.start(node, prefs, fallbackActive);
  }
}

export const processTunManager = new ProcessTunManager();
