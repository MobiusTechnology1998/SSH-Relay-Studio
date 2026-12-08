import { ChildProcess, spawn } from 'child_process';
import crypto from 'crypto';
import { app } from 'electron';
import fs from 'fs';
import path from 'path';
import {
  buildHysteriaServerYaml,
  buildSingBoxUdpHopperConfig,
  expandQuicPortRange,
} from '../../shared/hysteriaConfig';
import {
  createLineSplitter,
  parseHysteriaLogLine,
  stripAnsi,
} from '../../shared/hysteriaLogParser';
import type {
  ActionResult,
  QuicServerConfigInput,
  QuicServerStatus,
} from '../../shared/types';
import { logger } from '../logger';
import {
  downloadSingBoxBinary,
  inspectHysteriaBinary,
  inspectSingBoxBinary,
} from '../platform/binaryMgr';
import { generateSelfSignedTlsCert } from '../platform/selfSignedCert';
import { execCmd, IS_WINDOWS, runPowerShell } from '../platform/shell';
import { allowUdpFirewallPort, allowUdpFirewallPortRange } from './firewallMgr';

interface PersistedQuicServerState {
  udpPort: number;
  portRange: string;
  sni: string;
  authToken: string;
  obfsPassword: string;
  certPinSha256: string;
  maxUpMbps: number;
  maxDownMbps: number;
}

const TASK_NAME = 'SSHRelayStudio-QUIC';
const HOPPER_TASK_NAME = 'SSHRelayStudio-QUIC-Hopper';

class QuicServerManager {
  private child: ChildProcess | null = null;
  private hopperChild: ChildProcess | null = null;
  private lastError: string | null = null;

  private get workDir(): string {
    if (IS_WINDOWS) {
      return 'C:\\ProgramData\\SSHRelayStudio\\quic';
    }
    return path.join(app.getPath('userData'), 'quic-server');
  }

  private get statePath(): string {
    return path.join(this.workDir, 'state.json');
  }

  private get certPath(): string {
    return path.join(this.workDir, 'server.crt');
  }

  private get keyPath(): string {
    return path.join(this.workDir, 'server.key');
  }

  private get yamlPath(): string {
    return path.join(this.workDir, 'server.yaml');
  }

  private get hopperConfigPath(): string {
    return path.join(this.workDir, 'udp-hopper.json');
  }

  private loadPersistedState(): PersistedQuicServerState | null {
    try {
      if (!fs.existsSync(this.statePath)) return null;
      const parsed = JSON.parse(fs.readFileSync(this.statePath, 'utf8')) as Partial<PersistedQuicServerState>;
      if (!parsed.authToken || !parsed.certPinSha256) return null;
      return {
        udpPort: parsed.udpPort ?? 53623,
        portRange: typeof parsed.portRange === 'string' ? parsed.portRange.trim() : '',
        sni: parsed.sni || 'www.bing.com',
        authToken: parsed.authToken,
        obfsPassword: parsed.obfsPassword || '',
        certPinSha256: parsed.certPinSha256,
        maxUpMbps: parsed.maxUpMbps ?? 200,
        maxDownMbps: parsed.maxDownMbps ?? 200,
      };
    } catch {
      return null;
    }
  }

  private savePersistedState(state: PersistedQuicServerState): void {
    fs.mkdirSync(this.workDir, { recursive: true });
    fs.writeFileSync(this.statePath, JSON.stringify(state, null, 2), 'utf8');
  }

  private async isNamedStartupTaskConfigured(taskName: string): Promise<boolean> {
    if (!IS_WINDOWS) return false;
    // Fast native Win32 check (~30ms) — completely immune to PowerShell/CIM concurrency timeouts and OS language
    const st = await execCmd('schtasks.exe', ['/Query', '/TN', taskName], { timeoutMs: 6000 });
    if (st.code === 0) {
      return true;
    }
    // Also check root-prefixed path in case Task Scheduler requires leading backslash
    const stRoot = await execCmd('schtasks.exe', ['/Query', '/TN', `\\${taskName}`], {
      timeoutMs: 6000,
    });
    if (stRoot.code === 0) {
      return true;
    }
    // Fallback to PowerShell only if schtasks failed unexpectedly (e.g. non-standard environment)
    if (!st.stderr && !stRoot.stderr) {
      const ps = await runPowerShell(
        `if (Get-ScheduledTask -TaskName '${taskName}' -ErrorAction SilentlyContinue) { 'YES' } else { 'NO' }`,
        15000
      );
      return ps.stdout.trim().includes('YES');
    }
    return false;
  }

  private async isNamedStartupTaskMatchingTarget(
    taskName: string,
    binPath: string,
    configPath: string
  ): Promise<boolean> {
    if (!IS_WINDOWS) return false;
    const xmlRes = await execCmd('schtasks.exe', ['/Query', '/TN', taskName, '/XML'], {
      timeoutMs: 6000,
    });
    if (xmlRes.code !== 0 || !xmlRes.stdout) return false;
    const lowerXml = xmlRes.stdout.toLowerCase();
    return lowerXml.includes(binPath.toLowerCase()) && lowerXml.includes(configPath.toLowerCase());
  }

  private async registerWindowsStartupTask(
    taskName: string,
    binPath: string,
    argument: string
  ): Promise<{ ok: boolean; error?: string }> {
    const psScript = `
      $ErrorActionPreference = 'Stop'
      $action = New-ScheduledTaskAction -Execute '${binPath.replace(/'/g, "''")}' -Argument '${argument.replace(/'/g, "''")}'
      $trigger = New-ScheduledTaskTrigger -AtStartup
      $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
      $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit (New-TimeSpan -Days 0)
      Register-ScheduledTask -TaskName '${taskName}' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    `;
    const res = await runPowerShell(psScript, 15000);
    if (res.code !== 0) {
      return { ok: false, error: res.stderr.trim() || res.stdout.trim() };
    }
    return { ok: true };
  }

  private async removeWindowsStartupTask(taskName: string): Promise<void> {
    if (!IS_WINDOWS) return;
    await execCmd('schtasks.exe', ['/Delete', '/TN', taskName, '/F'], { timeoutMs: 6000 });
  }

  private async isExternalServerProcessRunning(): Promise<number | null> {
    if (this.child && this.child.pid && this.child.exitCode === null) {
      return this.child.pid;
    }
    if (!IS_WINDOWS) return null;
    // Fast native pre-check (~25ms): avoid spawning PowerShell/CIM when no hysteria.exe process exists
    const tl = await execCmd(
      'tasklist.exe',
      ['/FI', 'IMAGENAME eq hysteria.exe', '/FO', 'CSV', '/NH'],
      { timeoutMs: 5000 }
    );
    const lines = tl.stdout
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.toLowerCase().startsWith('"hysteria.exe"'));
    if (lines.length === 0) {
      return null;
    }
    // Verify via CIM that it's running in server mode (not a Client A process on the same machine)
    const res = await runPowerShell(
      `$p = Get-CimInstance Win32_Process -Filter "Name='hysteria.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*server*' } | Select-Object -First 1; if ($p) { $p.ProcessId }`,
      12000
    );
    const pid = Number.parseInt(res.stdout.trim(), 10);
    return Number.isInteger(pid) && pid > 0 ? pid : null;
  }

  private async isExternalHopperProcessRunning(): Promise<number | null> {
    if (this.hopperChild && this.hopperChild.pid && this.hopperChild.exitCode === null) {
      return this.hopperChild.pid;
    }
    if (!IS_WINDOWS) return null;
    const tl = await execCmd(
      'tasklist.exe',
      ['/FI', 'IMAGENAME eq sing-box.exe', '/FO', 'CSV', '/NH'],
      { timeoutMs: 5000 }
    );
    const lines = tl.stdout
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.toLowerCase().startsWith('"sing-box.exe"'));
    if (lines.length === 0) {
      return null;
    }
    // Match ONLY the Server B UDP hopper instance (never Client A Split-TUN sing-box)
    const res = await runPowerShell(
      `$p = Get-CimInstance Win32_Process -Filter "Name='sing-box.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*udp-hopper.json*' } | Select-Object -First 1; if ($p) { $p.ProcessId }`,
      12000
    );
    const pid = Number.parseInt(res.stdout.trim(), 10);
    return Number.isInteger(pid) && pid > 0 ? pid : null;
  }

  private async stopHopperOnly(): Promise<void> {
    const hopper = this.hopperChild;
    this.hopperChild = null;

    if (hopper && hopper.pid) {
      try {
        if (IS_WINDOWS) {
          await execCmd('taskkill', ['/F', '/T', '/PID', String(hopper.pid)], { timeoutMs: 5000 });
        } else {
          hopper.kill('SIGTERM');
        }
      } catch {
        try {
          hopper.kill();
        } catch {
          // Ignore
        }
      }
    }

    if (IS_WINDOWS) {
      await runPowerShell(
        `Get-CimInstance Win32_Process -Filter "Name='sing-box.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*udp-hopper.json*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`,
        8000
      );
    }
  }

  public async getStatus(customBinaryPath?: string): Promise<QuicServerStatus> {
    const [
      bin,
      singBoxBin,
      externalPid,
      hopperPid,
      startupTaskConfigured,
      hopRelayStartupTaskConfigured,
    ] = await Promise.all([
      inspectHysteriaBinary('serverB', customBinaryPath),
      inspectSingBoxBinary(undefined, 'serverB'),
      this.isExternalServerProcessRunning(),
      this.isExternalHopperProcessRunning(),
      this.isNamedStartupTaskConfigured(TASK_NAME),
      this.isNamedStartupTaskConfigured(HOPPER_TASK_NAME),
    ]);

    const saved = this.loadPersistedState();
    const configured = Boolean(saved && fs.existsSync(this.yamlPath) && fs.existsSync(this.certPath));

    let hopRelayPortCount = 0;
    const savedPortRange = saved?.portRange ?? '';
    if (saved && savedPortRange) {
      try {
        hopRelayPortCount = expandQuicPortRange(savedPortRange, saved.udpPort).extraPorts.length;
      } catch {
        hopRelayPortCount = 0;
      }
    }

    return {
      binaryInstalled: bin.installed,
      binaryPath: bin.path,
      binaryVersion: bin.version,
      configured,
      running: externalPid !== null,
      pid: externalPid,
      udpPort: saved?.udpPort ?? 53623,
      portRange: savedPortRange,
      sni: saved?.sni ?? 'www.bing.com',
      authToken: saved?.authToken ?? '',
      obfsPassword: saved?.obfsPassword ?? '',
      certPinSha256: saved?.certPinSha256 ?? '',
      maxUpMbps: saved?.maxUpMbps ?? 200,
      maxDownMbps: saved?.maxDownMbps ?? 200,
      startupTaskConfigured,
      hopRelayInstalled: singBoxBin.installed,
      hopRelayBinaryPath: singBoxBin.path,
      hopRelayBinaryVersion: singBoxBin.version,
      hopRelayRunning: hopperPid !== null,
      hopRelayPid: hopperPid,
      hopRelayPortCount,
      hopRelayStartupTaskConfigured,
      lastError: this.lastError,
    };
  }

  public async deployAndStart(
    cfg: QuicServerConfigInput,
    customBinaryPath?: string
  ): Promise<ActionResult<QuicServerStatus>> {
    const bin = await inspectHysteriaBinary('serverB', customBinaryPath);
    if (!bin.installed) {
      return {
        ok: false,
        message: '尚未安装 Hysteria 2 引擎，请先点击「一键下载 Hysteria 2」或「导入本地文件」。',
      };
    }

    if (!Number.isInteger(cfg.udpPort) || cfg.udpPort < 1 || cfg.udpPort > 65535) {
      return { ok: false, message: `无效 UDP 端口: ${cfg.udpPort}` };
    }

    let hopInfo: ReturnType<typeof expandQuicPortRange>;
    try {
      hopInfo = expandQuicPortRange(cfg.portRange, cfg.udpPort);
    } catch (err) {
      return { ok: false, message: (err as Error).message };
    }

    // If UDP port hopping is enabled, ensure serverB sing-box.exe is installed (auto-download if missing)
    let singBoxBin = await inspectSingBoxBinary(undefined, 'serverB');
    if (hopInfo.enabled && !singBoxBin.installed) {
      logger.info(
        'serverB',
        `已启用 UDP 端口跳跃 (${hopInfo.portSpec})，正在自动下载 sing-box 转发内核...`
      );
      const dlRes = await downloadSingBoxBinary(undefined, 'serverB');
      if (!dlRes.ok || !dlRes.data?.installed) {
        return {
          ok: false,
          message: `启用 UDP 端口跳跃需要 sing-box 转发内核，自动下载失败：${dlRes.message}`,
          data: await this.getStatus(customBinaryPath),
        };
      }
      singBoxBin = dlRes.data;
    }

    await this.stop();
    this.lastError = null;

    fs.mkdirSync(this.workDir, { recursive: true });
    const existing = this.loadPersistedState();
    const cleanSni = (cfg.sni || 'www.bing.com').trim();

    let certPinSha256 = existing?.certPinSha256 || '';
    const needNewCert =
      !fs.existsSync(this.certPath) ||
      !fs.existsSync(this.keyPath) ||
      !certPinSha256 ||
      existing?.sni !== cleanSni;

    if (needNewCert) {
      const generated = generateSelfSignedTlsCert(cleanSni);
      fs.writeFileSync(this.certPath, generated.certPem, 'utf8');
      fs.writeFileSync(this.keyPath, generated.keyPem, { encoding: 'utf8', mode: 0o600 });
      certPinSha256 = generated.pinSha256;
      logger.info('serverB', `已生成 QUIC 自签名 TLS 1.3 证书 (SNI=${cleanSni}, SHA256=${certPinSha256})`);
    }

    const authToken =
      existing?.authToken || crypto.randomBytes(24).toString('base64url');
    const obfsPassword = cfg.enableObfs
      ? existing?.obfsPassword || crypto.randomBytes(16).toString('base64url')
      : '';

    const yaml = buildHysteriaServerYaml({
      udpPort: cfg.udpPort,
      certPath: this.certPath,
      keyPath: this.keyPath,
      authToken,
      obfsPassword,
      maxUpMbps: cfg.maxUpMbps,
      maxDownMbps: cfg.maxDownMbps,
    });
    fs.writeFileSync(this.yamlPath, yaml, 'utf8');

    const persisted: PersistedQuicServerState = {
      udpPort: cfg.udpPort,
      portRange: hopInfo.enabled ? hopInfo.portSpec : '',
      sni: cleanSni,
      authToken,
      obfsPassword,
      certPinSha256,
      maxUpMbps: cfg.maxUpMbps,
      maxDownMbps: cfg.maxDownMbps,
    };
    this.savePersistedState(persisted);

    if (IS_WINDOWS) {
      if (hopInfo.enabled) {
        const fwRangeRes = await allowUdpFirewallPortRange(hopInfo.firewallTokens);
        if (!fwRangeRes.ok) {
          logger.warn(
            'serverB',
            `放行 UDP 端口跳跃防火墙失败（继续尝试启动服务）: ${fwRangeRes.message}`
          );
        }
      } else {
        const fwRes = await allowUdpFirewallPort(cfg.udpPort);
        if (!fwRes.ok) {
          logger.warn('serverB', `放行 UDP 防火墙失败（继续尝试启动服务）: ${fwRes.message}`);
        }
      }
    }

    // 1. Spawn Hysteria 2 primary server
    try {
      const child = spawn(bin.path, ['server', '-c', this.yamlPath], {
        windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      this.child = child;

      let startupErr = '';
      const handleServerLine = (rawLine: string) => {
        const parsed = parseHysteriaLogLine(rawLine, 'server');
        if (!parsed) return;
        if (parsed.isErrorLike) {
          startupErr = parsed.message;
        }
        logger.add(parsed.level, 'serverB', parsed.message);
      };
      const stdoutSplitter = createLineSplitter(handleServerLine);
      const stderrSplitter = createLineSplitter(handleServerLine);

      child.stdout?.on('data', (chunk: Buffer) => {
        stdoutSplitter.push(chunk.toString('utf8'));
      });
      child.stderr?.on('data', (chunk: Buffer) => {
        stderrSplitter.push(chunk.toString('utf8'));
      });

      child.once('exit', (code) => {
        stdoutSplitter.flush();
        stderrSplitter.flush();
        if (this.child === child) {
          this.child = null;
          if (code !== 0 && code !== null) {
            this.lastError = startupErr || `Hysteria 2 服务端退出 (code=${code})`;
            logger.error('serverB', `QUIC 服务端异常退出: ${this.lastError}`);
          }
        }
      });

      // Wait briefly to confirm process didn't immediately crash on bind/config error
      await new Promise((r) => setTimeout(r, 1200));
      if (!this.child || this.child.exitCode !== null) {
        const msg = `Hysteria 2 服务端启动失败: ${startupErr || this.lastError || '进程提前退出'}`;
        this.lastError = msg;
        return { ok: false, message: msg, data: await this.getStatus(customBinaryPath) };
      }
    } catch (err) {
      const msg = `启动 Hysteria 2 服务端失败: ${(err as Error).message}`;
      this.lastError = msg;
      logger.error('serverB', msg);
      return { ok: false, message: msg, data: await this.getStatus(customBinaryPath) };
    }

    // 2. Start or clean up companion sing-box UDP port-hopping forwarder
    if (hopInfo.enabled) {
      const hopperJson = buildSingBoxUdpHopperConfig({
        baseUdpPort: cfg.udpPort,
        forwardPorts: hopInfo.extraPorts,
      });
      fs.writeFileSync(this.hopperConfigPath, hopperJson, 'utf8');

      // Pre-flight config check against the installed sing-box binary
      const checkRes = await execCmd(singBoxBin.path, ['check', '-c', this.hopperConfigPath], {
        timeoutMs: 8000,
      });
      if (checkRes.code !== 0) {
        const errOut = stripAnsi(`${checkRes.stderr}\n${checkRes.stdout}`).trim();
        const msg = `UDP 端口跳跃配置校验失败: ${errOut || `exit code ${checkRes.code}`}`;
        this.lastError = msg;
        logger.error('serverB', msg);
        return { ok: false, message: msg, data: await this.getStatus(customBinaryPath) };
      }

      try {
        const hopper = spawn(singBoxBin.path, ['run', '-c', this.hopperConfigPath], {
          windowsHide: true,
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        this.hopperChild = hopper;

        let hopperErr = '';
        const handleHopperLine = (rawLine: string) => {
          const line = stripAnsi(rawLine).trim();
          if (!line) return;
          const lower = line.toLowerCase();
          if (lower.includes('fatal') || lower.includes('error')) {
            hopperErr = line;
            logger.warn('serverB', `[UDP-Hopper] ${line}`);
          }
        };
        const outSplit = createLineSplitter(handleHopperLine);
        const errSplit = createLineSplitter(handleHopperLine);

        hopper.stdout?.on('data', (c: Buffer) => outSplit.push(c.toString('utf8')));
        hopper.stderr?.on('data', (c: Buffer) => errSplit.push(c.toString('utf8')));

        hopper.once('exit', (code) => {
          outSplit.flush();
          errSplit.flush();
          if (this.hopperChild === hopper) {
            this.hopperChild = null;
            if (code !== 0 && code !== null) {
              const reason = hopperErr || `sing-box UDP 转发器退出 (code=${code})`;
              this.lastError = reason;
              logger.error('serverB', `UDP 端口跳跃转发器异常退出: ${reason}`);
            }
          }
        });

        await new Promise((r) => setTimeout(r, 900));
        if (!this.hopperChild || this.hopperChild.exitCode !== null) {
          const msg = `UDP 端口跳跃转发器启动失败: ${hopperErr || this.lastError || '端口可能被占用'}`;
          this.lastError = msg;
          return { ok: false, message: msg, data: await this.getStatus(customBinaryPath) };
        }

        logger.success(
          'serverB',
          `QUIC (Hysteria 2) + UDP 端口跳跃已启动！主端口 UDP :${cfg.udpPort}，跳跃区间 ${hopInfo.portSpec}（共 ${hopInfo.allPorts.length} 个端口，请在云安全组放行 UDP ${hopInfo.portSpec}）`
        );
        return {
          ok: true,
          message: `QUIC 服务端与 UDP 端口跳跃已就绪（UDP ${hopInfo.portSpec}，共 ${hopInfo.allPorts.length} 个端口）。请在云安全组放行 UDP ${hopInfo.portSpec} 后重新复制配对码！`,
          data: await this.getStatus(customBinaryPath),
        };
      } catch (err) {
        const msg = `启动 UDP 端口跳跃转发器失败: ${(err as Error).message}`;
        this.lastError = msg;
        logger.error('serverB', msg);
        return { ok: false, message: msg, data: await this.getStatus(customBinaryPath) };
      }
    } else {
      // Port hopping disabled: clean up stale config & scheduled task if any
      try {
        if (fs.existsSync(this.hopperConfigPath)) {
          fs.unlinkSync(this.hopperConfigPath);
        }
      } catch {
        // Ignore cleanup failure
      }
      await this.removeWindowsStartupTask(HOPPER_TASK_NAME);
    }

    logger.success(
      'serverB',
      `QUIC (Hysteria 2) 服务端已启动！监听 UDP :${cfg.udpPort}（请在云安全组放行 UDP ${cfg.udpPort}）`
    );
    return {
      ok: true,
      message: `QUIC 服务端已启动（UDP :${cfg.udpPort}），已自动生成证书指纹并写入防火墙。请在云安全组放行 UDP ${cfg.udpPort} 后重新导出配对码！`,
      data: await this.getStatus(customBinaryPath),
    };
  }

  public async stop(): Promise<ActionResult> {
    const child = this.child;
    this.child = null;

    if (child && child.pid) {
      try {
        if (IS_WINDOWS) {
          await execCmd('taskkill', ['/F', '/T', '/PID', String(child.pid)], { timeoutMs: 5000 });
        } else {
          child.kill('SIGTERM');
        }
      } catch {
        try {
          child.kill();
        } catch {
          // Ignore
        }
      }
    }

    await this.stopHopperOnly();

    // Also stop any background scheduled-task instance on Windows
    if (IS_WINDOWS) {
      await runPowerShell(
        `Get-CimInstance Win32_Process -Filter "Name='hysteria.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -like '*server*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }`,
        8000
      );
    }

    logger.info('serverB', '已停止 QUIC (Hysteria 2) 服务端与端口跳跃转发器');
    return { ok: true, message: 'QUIC 服务端已停止' };
  }

  /**
   * Registers Windows Scheduled Tasks running as SYSTEM on boot with automatic restart-on-failure
   * so both Hysteria 2 QUIC relay and (when enabled) the sing-box UDP port-hopping forwarder
   * survive Device B reboots just like sshd.
   */
  public async configureStartupTask(customBinaryPath?: string): Promise<ActionResult<QuicServerStatus>> {
    if (!IS_WINDOWS) {
      return { ok: false, message: '仅支持在 Windows 设备 B 上注册开机自启计划任务' };
    }
    const bin = await inspectHysteriaBinary('serverB', customBinaryPath);
    if (!bin.installed || !fs.existsSync(this.yamlPath)) {
      return { ok: false, message: '请先部署并启动 QUIC 服务端，再配置开机自启任务' };
    }

    const saved = this.loadPersistedState();
    const hopEnabled = Boolean(saved?.portRange && fs.existsSync(this.hopperConfigPath));

    // 1. Primary Hysteria 2 task
    const quicTaskMatches = await this.isNamedStartupTaskMatchingTarget(
      TASK_NAME,
      bin.path,
      this.yamlPath
    );
    if (!quicTaskMatches) {
      const reg = await this.registerWindowsStartupTask(
        TASK_NAME,
        bin.path,
        `server -c "${this.yamlPath}"`
      );
      if (!reg.ok) {
        const msg = `注册 QUIC 开机自启任务失败: ${reg.error}`;
        logger.error('serverB', msg);
        return { ok: false, message: msg };
      }
      logger.success('serverB', `已注册 Windows 开机自启与崩溃自愈任务 (${TASK_NAME})`);
    } else {
      logger.info('serverB', `开机自启计划任务 (${TASK_NAME}) 已存在且配置一致，跳过重复注册`);
    }

    // 2. Companion UDP port-hopping task (when port hopping is enabled)
    if (hopEnabled) {
      const singBoxBin = await inspectSingBoxBinary(undefined, 'serverB');
      if (!singBoxBin.installed) {
        return {
          ok: false,
          message: '未找到设备 B 的 sing-box.exe，请重新点击一键部署以补齐 UDP 端口跳跃组件',
          data: await this.getStatus(customBinaryPath),
        };
      }
      const hopperTaskMatches = await this.isNamedStartupTaskMatchingTarget(
        HOPPER_TASK_NAME,
        singBoxBin.path,
        this.hopperConfigPath
      );
      if (!hopperTaskMatches) {
        const regHop = await this.registerWindowsStartupTask(
          HOPPER_TASK_NAME,
          singBoxBin.path,
          `run -c "${this.hopperConfigPath}"`
        );
        if (!regHop.ok) {
          const msg = `注册 UDP 端口跳跃开机自启任务失败: ${regHop.error}`;
          logger.error('serverB', msg);
          return { ok: false, message: msg, data: await this.getStatus(customBinaryPath) };
        }
        logger.success('serverB', `已注册 UDP 端口跳跃开机自启任务 (${HOPPER_TASK_NAME})`);
      } else {
        logger.info('serverB', `开机自启计划任务 (${HOPPER_TASK_NAME}) 已存在且配置一致，跳过重复注册`);
      }
    } else {
      await this.removeWindowsStartupTask(HOPPER_TASK_NAME);
    }

    return {
      ok: true,
      message: hopEnabled
        ? `已配置 QUIC 服务端与 UDP 端口跳跃开机自启任务 (${TASK_NAME} + ${HOPPER_TASK_NAME})`
        : `已配置 QUIC 服务端开机自启与异常重启自愈（计划任务: ${TASK_NAME}）`,
      data: await this.getStatus(customBinaryPath),
    };
  }
}

export const quicServerMgr = new QuicServerManager();
