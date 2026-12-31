import type { ProxyTarget } from '../../shared/proxyTargets';
import { once } from 'events';
import { spawn } from 'child_process';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { buildProxiedAppLaunchSpec } from '../../shared/commandBuilders';
import type {
  ActionResult,
  DetectedDesktopApp,
  NodeProfile,
  ProxiedAppProfile,
} from '../../shared/types';
import { logger } from '../logger';
import { IS_WINDOWS, runPowerShell } from '../platform/shell';
import { expandWindowsEnvVars } from './browserLauncher';

/**
 * Checks sibling files beside an executable to accurately detect Electron / Chromium apps
 * (e.g. `resources/app.asar`, `chrome_100_percent.pak`, `libEGL.dll`).
 */
function hasElectronOrChromiumRuntimeFiles(exePath: string): boolean {
  try {
    const dir = path.dirname(exePath);
    const probes = [
      path.join(dir, 'resources', 'app.asar'),
      path.join(dir, 'chrome_100_percent.pak'),
      path.join(dir, 'icudtl.dat'),
    ];
    return probes.some((p) => fs.existsSync(p));
  } catch {
    return false;
  }
}

// Read the current user's package registration. No directory scan or
// permission changes in WindowsApps, where versioned paths change on update.
async function findStoreChatGPT(): Promise<string | undefined> {
  const result = await runPowerShell(
    [
      "foreach ($name in @('OpenAI.Codex', 'OpenAI.ChatGPT-Desktop')) {",
      "  $pkg = Get-AppxPackage -Name $name -ErrorAction SilentlyContinue | Select-Object -First 1",
      "  if (!$pkg -or $pkg.PackageFamilyName -ne ($name + '_2p2nqsd0c76g0')) { continue }",
      "  $exe = Join-Path $pkg.InstallLocation 'app\\ChatGPT.exe'",
      "  if (Test-Path -LiteralPath $exe -PathType Leaf) { $exe; break }",
      "  $manifest = Get-AppxPackageManifest -Package $pkg.PackageFullName -ErrorAction SilentlyContinue",
      "  foreach ($item in $manifest.Package.Applications.Application) {",
      "    if ($item.Executable -and (Split-Path -Leaf $item.Executable) -eq 'ChatGPT.exe') {",
      "      Join-Path $pkg.InstallLocation $item.Executable",
      "      return",
      "    }",
      "  }",
      "}",
    ].join('\n'),
    6000
  );
  const exe = result.stdout.trim();
  return result.code === 0 && isStoreChatGPT(exe) && fs.existsSync(exe) ? exe : undefined;
}

function isStoreChatGPT(exe: string): boolean {
  return /^[a-z]:\\(?:Program Files\\)?WindowsApps\\OpenAI\.(?:ChatGPT-Desktop|Codex)_[\d.]+_(?:x64|arm64|x86|neutral)__2p2nqsd0c76g0\\(?:app\\)?ChatGPT\.exe$/i.test(exe);
}

export async function detectCommonDesktopApps(): Promise<DetectedDesktopApp[]> {
  if (!IS_WINDOWS) {
    return [];
  }

  const localAppData = process.env.LOCALAPPDATA || '';
  const programFiles = process.env.ProgramFiles || 'C:\\Program Files';
  const programFilesX86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
  const sysRoot = process.env.SystemRoot || 'C:\\Windows';

  const storeChatGPT = await findStoreChatGPT();
  const candidates: Array<{
    id: string;
    name: string;
    category: DetectedDesktopApp['category'];
    suggestedMode: DetectedDesktopApp['suggestedMode'];
    paths: string[];
  }> = [
    {
      id: 'cursor',
      name: 'Cursor',
      category: 'editor',
      suggestedMode: 'auto',
      paths: [path.join(localAppData, 'Programs', 'cursor', 'Cursor.exe')],
    },
    {
      id: 'vscode',
      name: 'VS Code',
      category: 'editor',
      suggestedMode: 'auto',
      paths: [
        path.join(localAppData, 'Programs', 'Microsoft VS Code', 'Code.exe'),
        path.join(programFiles, 'Microsoft VS Code', 'Code.exe'),
      ],
    },
    {
      id: 'windsurf',
      name: 'Windsurf',
      category: 'editor',
      suggestedMode: 'auto',
      paths: [path.join(localAppData, 'Programs', 'Windsurf', 'Windsurf.exe')],
    },
    {
      id: 'antigravity',
      name: 'Antigravity',
      category: 'editor',
      suggestedMode: 'auto',
      paths: [
        path.join(localAppData, 'Programs', 'Antigravity', 'Antigravity.exe'),
        path.join(programFiles, 'Antigravity', 'Antigravity.exe'),
        path.join(programFilesX86, 'Antigravity', 'Antigravity.exe'),
        path.join(localAppData, 'Antigravity', 'Antigravity.exe'),
      ],
    },
    {
      id: 'chatgpt',
      name: 'ChatGPT',
      category: 'chat',
      suggestedMode: 'chromiumArgs',
      paths: [
        ...(storeChatGPT ? [storeChatGPT] : []),
        path.join(localAppData, 'Programs', 'ChatGPT', 'ChatGPT.exe'),
      ],
    },
    {
      id: 'claude',
      name: 'Claude Desktop',
      category: 'other',
      suggestedMode: 'auto',
      paths: [path.join(localAppData, 'AnthropicClaude', 'claude.exe')],
    },
    {
      id: 'wt',
      name: 'Windows Terminal',
      category: 'terminal',
      suggestedMode: 'envOnly',
      paths: [path.join(localAppData, 'Microsoft', 'WindowsApps', 'wt.exe')],
    },
    {
      id: 'pwsh',
      name: 'PowerShell',
      category: 'terminal',
      suggestedMode: 'envOnly',
      paths: [
        path.join(programFiles, 'PowerShell', '7', 'pwsh.exe'),
        path.join(sysRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'),
      ],
    },
    {
      id: 'git-bash',
      name: 'Git Bash',
      category: 'terminal',
      suggestedMode: 'envOnly',
      paths: [
        path.join(programFiles, 'Git', 'git-bash.exe'),
        path.join(programFilesX86, 'Git', 'git-bash.exe'),
      ],
    },
    {
      id: 'telegram',
      name: 'Telegram',
      category: 'chat',
      suggestedMode: 'envOnly',
      paths: [
        path.join(process.env.APPDATA || '', 'Telegram Desktop', 'Telegram.exe'),
        path.join(localAppData, 'Telegram Desktop', 'Telegram.exe'),
      ],
    },
    {
      id: 'discord',
      name: 'Discord',
      category: 'chat',
      suggestedMode: 'auto',
      paths: [path.join(localAppData, 'Discord', 'Update.exe')],
    },
    {
      id: 'postman',
      name: 'Postman',
      category: 'other',
      suggestedMode: 'auto',
      paths: [path.join(localAppData, 'Postman', 'Postman.exe')],
    },
    {
      id: 'obsidian',
      name: 'Obsidian',
      category: 'other',
      suggestedMode: 'auto',
      paths: [path.join(localAppData, 'Programs', 'obsidian', 'Obsidian.exe')],
    },
    {
      id: 'chrome',
      name: 'Google Chrome',
      category: 'browser',
      suggestedMode: 'chromiumArgs',
      paths: [
        path.join(programFiles, 'Google', 'Chrome', 'Application', 'chrome.exe'),
        path.join(programFilesX86, 'Google', 'Chrome', 'Application', 'chrome.exe'),
        path.join(localAppData, 'Google', 'Chrome', 'Application', 'chrome.exe'),
      ],
    },
    {
      id: 'edge',
      name: 'Microsoft Edge',
      category: 'browser',
      suggestedMode: 'chromiumArgs',
      paths: [
        path.join(programFilesX86, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
        path.join(programFiles, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
        path.join(localAppData, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
      ],
    },
  ];

  const detected: DetectedDesktopApp[] = [];
  for (const item of candidates) {
    const found = item.paths.find((p) => p && fs.existsSync(p));
    if (found) {
      detected.push({
        id: item.id,
        name: item.name,
        exePath: found,
        category: item.category,
        suggestedMode: item.suggestedMode,
      });
    }
  }
  return detected;
}

function resolveIsolatedAppProfileDir(appId: string): string {
  const safeId = appId.replace(/[^a-zA-Z0-9_-]/g, '_');
  const baseDir =
    process.env.LOCALAPPDATA || path.join(os.homedir(), '.local', 'share');
  return path.join(baseDir, 'SSHRelayStudio', 'AppProfiles', safeId);
}

/**
 * Launches a single specified application with process-scoped proxy environment variables
 * (and Chromium/Electron `--proxy-server` flags when applicable).
 * Does NOT modify Windows system proxy settings or affect any other running application.
 */
export async function launchProxiedApp(
  appProfile: ProxiedAppProfile,
  node: Pick<NodeProfile, 'mode' | 'localPort' | 'engine'>,
  fallbackActive = false,
  guard?: {
    target: ProxyTarget;
    inspect: (exe: string, dir: string | undefined, proxy: string) => Promise<string>;
    valid: () => boolean;
  }
): Promise<ActionResult> {
  let resolvedExe = expandWindowsEnvVars(appProfile.exePath.trim());
  if (!resolvedExe) {
    return { ok: false, message: '请先指定要代理启动的程序路径（.exe）' };
  }
  if (IS_WINDOWS && isStoreChatGPT(resolvedExe) && !fs.existsSync(resolvedExe)) {
    resolvedExe = (await findStoreChatGPT()) ?? resolvedExe;
  }
  if (!fs.existsSync(resolvedExe)) {
    return { ok: false, message: `找不到可执行文件：${resolvedExe}` };
  }

  const hasElectronRuntime = hasElectronOrChromiumRuntimeFiles(resolvedExe);
  const isolatedProfileDir = appProfile.isolatedProfile
    ? resolveIsolatedAppProfileDir(appProfile.id)
    : undefined;

  const spec = buildProxiedAppLaunchSpec(appProfile, node, {
    hasElectronSiblingFiles: hasElectronRuntime,
    fallbackActive,
    isolatedProfileDir,
  });

  if (guard) {
    const state = await guard.inspect(resolvedExe, isolatedProfileDir, spec.httpProxyUrl);
    if (state === 'unknown') return { ok: false, message: '无法核实已有实例，已取消启动。请检查进程查询权限。' };
    if (state === 'conflict' || (state === 'matched' && guard.target.id === 'chatgpt')) {
      return { ok: false, message: '请先从托盘退出 ' + appProfile.name + (isolatedProfileDir ? ' 的专用实例' : '') + '，再单独启动。已有窗口未关闭。' };
    }
    if (!guard.valid()) return { ok: false, message: '隧道或代理模式已变化，请重新启动入口。' };
    if (!spec.args.includes('--disable-quic')) spec.args.push('--disable-quic');
    // The local relay bridges HTTP CONNECT even for SOCKS-backed nodes.
    spec.envPatch.ALL_PROXY = spec.envPatch.all_proxy = spec.httpProxyUrl;
    if (guard.target.id === 'antigravity') {
      spec.envPatch.grpc_proxy = spec.httpProxyUrl;
      spec.envPatch.no_grpc_proxy = spec.envPatch.NO_PROXY;
      spec.args.push('--new-window');
    }
    if (guard.target.kind === 'browser') spec.args.push('--no-first-run', '--no-default-browser-check', '--new-window');
  }

  const resolvedCwd = appProfile.cwd?.trim()
    ? expandWindowsEnvVars(appProfile.cwd.trim())
    : path.dirname(resolvedExe);
  const effectiveCwd = fs.existsSync(resolvedCwd) ? resolvedCwd : undefined;

  const childEnv: NodeJS.ProcessEnv = {
    ...process.env,
    ...spec.envPatch,
  };
  // Prevent parent Electron runtime flags from leaking into spawned Electron apps (e.g. Antigravity, Cursor, VS Code)
  delete childEnv.ELECTRON_RUN_AS_NODE;
  delete childEnv.ELECTRON_NO_ASAR;
  delete childEnv.ELECTRON_ENABLE_LOGGING;
  delete childEnv.ELECTRON_ENABLE_STACK_DUMPING;

  try {
    const child = spawn(resolvedExe, spec.args, {
      detached: true,
      stdio: 'ignore',
      windowsHide: false,
      cwd: effectiveCwd,
      env: childEnv,
    });
    // spawn() also reports access denied and missing executables asynchronously.
    await once(child, 'spawn');
    child.unref();

    if (guard) {
      let matched = false;
      for (const delay of [350, 850, 1400]) {
        await new Promise(resolve => setTimeout(resolve, delay));
        if (!guard.valid()) break;
        const state = await guard.inspect(resolvedExe, isolatedProfileDir, spec.httpProxyUrl);
        if (state === 'matched') { matched = true; break; }
        if (state === 'conflict') break;
      }
      if (!matched || !guard.valid()) {
        const message = appProfile.name + ' 已发起启动，但未确认代理实例。请检查程序策略、隧道或已有窗口。';
        logger.warn('clientA', message);
        return { ok: false, message };
      }
    }
    const modeDesc =
      spec.effectiveMode === 'chromiumArgs'
        ? '环境变量 + Chromium/Electron --proxy-server'
        : '独立进程代理环境变量 (HTTP_PROXY / ALL_PROXY)';

    logger.success(
      'clientA',
      `已定向代理启动「${appProfile.name}」(${path.basename(resolvedExe)}) -> ${spec.httpProxyUrl} [${modeDesc}]`
    );

    return {
      ok: true,
      message: `已定向代理启动「${appProfile.name}」（已传入代理 127.0.0.1:${node.localPort}）`,
    };
  } catch (err) {
    const msg = `启动「${appProfile.name}」失败: ${(err as Error).message}`;
    logger.error('clientA', msg);
    return { ok: false, message: msg };
  }
}
