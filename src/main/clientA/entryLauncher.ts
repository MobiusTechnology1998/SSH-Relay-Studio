import { spawn } from 'child_process';
import { once } from 'node:events';
import { buildProxiedAppLaunchSpec } from '../../shared/commandBuilders';
import fs from 'node:fs';
import path from 'node:path';
import type { ActionResult, AppSettings, ProcessTunTarget, TunnelStatus } from '../../shared/types';
import { findTarget, matchesTargetPath, targetProfile } from '../../shared/proxyTargets';
import { isLocalPortListening, IS_WINDOWS, runPowerShell } from '../platform/shell';
import { detectCommonDesktopApps, launchProxiedApp } from './appLauncher';

export function liveTarget(status: TunnelStatus, host?: string): ProcessTunTarget | undefined {
  if (status.state !== 'connected' || !Number.isInteger(status.localPort) || status.localPort < 1 || status.localPort > 65535) return;
  return { host, localPort: status.localPort, mode: status.mode,
    engine: status.fallbackActive ? 'openssh' : status.activeEngine };
}

// Inspect only this session's main window processes. Command lines stay in
// PowerShell. An existing desktop session may silently discard all new flags.
export async function inspectEntry(exe: string, profileDir: string | undefined, proxy: string) {
  const input = Buffer.from(JSON.stringify({ exe, name: path.win32.basename(exe), dir: profileDir || '', proxy })).toString('base64');
  const result = await runPowerShell([
    "$ErrorActionPreference = 'Stop'",
    "$spec = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + input + "')) | ConvertFrom-Json",
    '$session = (Get-Process -Id $PID).SessionId',
    '$rows = Get-CimInstance -ClassName Win32_Process -Filter "SessionId = $session" -Property Name,CommandLine,ExecutablePath',
    "$state = 'absent'",
    'foreach ($row in $rows) {',
    '  if ($row.Name -ine $spec.name) { continue }',
    '  $cmd = [string]$row.CommandLine',
    '  if (!$cmd) { return "unknown" }',
    '  $line = " " + $cmd.Replace([string][char]34, "") + " "',
    '  if ($line -match " --type=") { continue }',
    '  if ($spec.dir -and $line.IndexOf((" --user-data-dir=" + $spec.dir + " "), [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }',
    '  if ($row.ExecutablePath -ine $spec.exe -or !$line.Contains(" --proxy-server=" + $spec.proxy + " ")) { return "conflict" }',
    '  $state = "matched"',
    '}',
    '$state',
  ].join('\n'), 6000);
  const state = result.stdout.trim();
  return result.code === 0 && ['absent','matched','conflict'].includes(state) ? state : 'unknown';
}

// A detached console with ignored stdio has no usable terminal on Windows.
// Ask PowerShell to open its own console, inheriting this process-local patch.
async function launchTerminal(node: ProcessTunTarget): Promise<ActionResult> {
  const exePath = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const spec = buildProxiedAppLaunchSpec({
    launchMode: 'envOnly', exePath,
  }, node, {});
  const child = spawn(exePath, [
    '-NoProfile', '-NonInteractive', '-Command',
    "$ErrorActionPreference='Stop'; Start-Process -FilePath (Join-Path $PSHOME 'powershell.exe') -ArgumentList '-NoLogo','-NoExit'",
  ], { stdio: 'ignore', windowsHide: true, cwd: process.env.USERPROFILE, env: { ...process.env, ...spec.envPatch } });
  const [code] = await once(child, 'close');
  return code === 0
    ? { ok: true, message: '已打开代理终端 · ' + spec.httpProxyUrl }
    : { ok: false, message: '无法打开代理终端，请检查 PowerShell。' };
}

const pending = new Set<string>();

export async function launchEntry(
  id: string, settings: AppSettings, current: () => TunnelStatus, capturing: () => boolean
): Promise<ActionResult> {
  if (!IS_WINDOWS) return { ok: false, message: '应用启动仅支持 Windows。' };
  const target = findTarget(id);
  if (!target && id !== 'powershell') return { ok: false, message: '未知应用入口。' };
  if (pending.has(id)) return { ok: false, message: '此入口正在启动，请稍候。' };
  pending.add(id);
  try {
    const original = current();
    const node = liveTarget(original);
    if (!node || !(await isLocalPortListening(node.localPort))) return { ok: false, message: '隧道未就绪，请先连接节点。' };
    const valid = () => {
      const now = current();
      return !capturing() && now.state === 'connected' && now.nodeId === original.nodeId &&
        now.localPort === node.localPort && now.mode === node.mode && now.connectedSince === original.connectedSince;
    };
    if (!valid()) return { ok: false, message: '请先停止透明代理，并确认当前隧道已连接。' };
    if (!target) {
      return await launchTerminal(node);
    }
    const override = settings.processTun.entryPaths?.[target.id];
    const exe = override && fs.existsSync(override) ? override : (await detectCommonDesktopApps()).find(a => a.id === id)?.exePath;
    if (!exe || !matchesTargetPath(target, exe) || !fs.existsSync(exe)) {
      return { ok: false, message: '找不到 ' + target.exe + '，请通过「入口路径」选择程序。' };
    }
    return await launchProxiedApp(targetProfile(target, exe), node, original.fallbackActive,
      { target, inspect: inspectEntry, valid });
  } catch (err) {
    return { ok: false, message: '启动失败 · ' + (err as Error).message };
  } finally {
    pending.delete(id);
  }
}
