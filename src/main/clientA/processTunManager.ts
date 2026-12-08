import { ChildProcess, spawn } from 'child_process';
import { app } from 'electron';
import fs from 'fs';
import path from 'path';
import { decodeSshOutputChunk } from '../../shared/commandBuilders';
import { createLineSplitter, stripAnsi } from '../../shared/hysteriaLogParser';
import {
  buildSingBoxTunConfig,
  DEFAULT_PROCESS_TUN_INTERFACE,
  diagnoseSingBoxError,
} from '../../shared/singBoxConfig';
import type {
  ActionResult,
  NodeProfile,
  ProcessTunPrefs,
  ProcessTunStatus,
} from '../../shared/types';
import { logger } from '../logger';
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
 * Manages the per-process split-TUN sing-box daemon on Device A.
 * Routes ONLY matched target processes (e.g. Antigravity.exe + child plugins) through
 * the local SSH Relay Studio proxy port while all other Windows apps bypass directly.
 * Automatically tears down on tunnel disconnect or app exit so no stale TUN adapter remains.
 */
export class ProcessTunManager {
  private child: ChildProcess | null = null;
  private sessionEpoch = 0;
  private listeners = new Set<(status: ProcessTunStatus) => void>();
  private recentOutput = '';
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
    node: Pick<NodeProfile, 'mode' | 'localPort' | 'engine'>,
    prefs: ProcessTunPrefs,
    fallbackActive = false
  ): ActionResult<string> {
    try {
      const built = buildSingBoxTunConfig(node, prefs, { fallbackActive });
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
    node: Pick<NodeProfile, 'mode' | 'localPort' | 'engine'>,
    prefs: ProcessTunPrefs,
    fallbackActive = false
  ): Promise<ActionResult<ProcessTunStatus>> {
    await this.stop(true);

    if (IS_WINDOWS) {
      const isAdmin = await checkIsAdmin();
      if (!isAdmin) {
        const msg = '开启进程级透明代理（虚拟网卡 TUN）需要 Windows 管理员权限，请先点击「以管理员身份重启」。';
        this.emit({
          state: 'error',
          lastError: msg,
          diagnosticHint: '点击界面上的「以管理员身份重启」按钮通过 UAC 提权后再开启。',
        });
        return { ok: false, message: msg, data: this.getStatus() };
      }
    }

    const bin = await inspectSingBoxBinary(prefs.customSingBoxPath);
    if (!bin.installed) {
      const msg = '尚未安装 sing-box 内核，请先点击「一键下载 sing-box」或导入本地 sing-box.exe / .zip。';
      this.emit({
        state: 'error',
        lastError: msg,
        diagnosticHint: '支持一键下载官方发布包，或离线导入 sing-box.exe / windows-amd64.zip。',
      });
      return { ok: false, message: msg, data: this.getStatus() };
    }

    const portListening = await isLocalPortListening(node.localPort);
    if (!portListening) {
      const msg = `本地中转端口 127.0.0.1:${node.localPort} 尚未监听，请先在「隧道控制台」连接主隧道后再开启透明代理。`;
      this.emit({
        state: 'error',
        lastError: msg,
        diagnosticHint: '先启动主隧道确保本地端口已监听，避免接管目标进程后无法出网。',
      });
      return { ok: false, message: msg, data: this.getStatus() };
    }

    let built: ReturnType<typeof buildSingBoxTunConfig>;
    try {
      built = buildSingBoxTunConfig(node, prefs, { fallbackActive });
    } catch (err) {
      const msg = (err as Error).message;
      this.emit({ state: 'error', lastError: msg, diagnosticHint: null });
      return { ok: false, message: msg, data: this.getStatus() };
    }

    const cfgPath = this.configFilePath;
    try {
      fs.mkdirSync(path.dirname(cfgPath), { recursive: true });
      fs.writeFileSync(cfgPath, built.configJson, 'utf8');
    } catch (err) {
      const msg = `写入 sing-box 配置文件失败: ${(err as Error).message}`;
      this.emit({ state: 'error', lastError: msg, diagnosticHint: null });
      return { ok: false, message: msg, data: this.getStatus() };
    }

    // Pre-flight config validation against the actual installed sing-box binary
    const checkRes = await execCmd(bin.path, ['check', '-c', cfgPath], { timeoutMs: 8000 });
    if (checkRes.code !== 0) {
      const errOut = `${checkRes.stderr}\n${checkRes.stdout}`.trim();
      const hint = diagnoseSingBoxError(errOut);
      const msg = `sing-box 配置校验未通过: ${errOut || `exit code ${checkRes.code}`}`;
      logger.error('clientA', msg);
      this.emit({
        state: 'error',
        configPath: cfgPath,
        lastError: msg,
        diagnosticHint: hint,
      });
      return { ok: false, message: hint || msg, data: this.getStatus() };
    }

    const epoch = ++this.sessionEpoch;
    this.recentOutput = '';

    this.emit({
      state: 'starting',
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
      `正在启动进程级透明代理 (sing-box v${bin.version ?? '?'}, 网卡 ${built.interfaceName}) -> 127.0.0.1:${node.localPort}（生效规则 ${built.activeRuleCount} 条，进程 ${built.matchedProcessNames.length} 个，目录/正则 ${built.matchedPathRegexes.length} 条）`
    );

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

      const handleTunLine = (rawLine: string) => {
        const line = stripAnsi(rawLine).trim();
        if (!line) return;
        this.recentOutput = `${this.recentOutput}\n${line}`.slice(-4000);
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

    if (epoch !== this.sessionEpoch) {
      return { ok: false, message: '进程级透明代理启动已取消', data: this.getStatus() };
    }

    if (!startOutcome.ok) {
      await terminateProcessTree(this.child);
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

    this.emit({
      state: 'running',
      startedAt: Date.now(),
      lastError: null,
      diagnosticHint: null,
    });
    logger.success(
      'clientA',
      `进程级透明代理已启动 (PID ${child.pid ?? '?'} · 网卡 ${built.interfaceName})：仅已启用规则中的程序走 127.0.0.1:${node.localPort}，系统其余软件全部直连`
    );

    return {
      ok: true,
      message: `进程级透明代理已启动（${built.activeRuleCount} 条规则生效，其他软件保持直连）`,
      data: this.getStatus(),
    };
  }

  public async stop(silent = false): Promise<ActionResult<ProcessTunStatus>> {
    this.sessionEpoch += 1;
    const prev = this.child;
    this.child = null;
    const wasActive = this.status.state === 'running' || this.status.state === 'starting';

    await terminateProcessTree(prev);

    this.emit({
      state: 'stopped',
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
    node: Pick<NodeProfile, 'mode' | 'localPort' | 'engine'>,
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
