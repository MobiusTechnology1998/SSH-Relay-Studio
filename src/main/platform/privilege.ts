import { app } from 'electron';
import { execCmd, IS_WINDOWS, runPowerShell } from './shell';
import type { ActionResult } from '../../shared/types';

let cachedAdminStatus: boolean | null = null;

/**
 * Checks if the current process is running with Windows Administrator privileges.
 */
export async function checkIsAdmin(forceRefresh = false): Promise<boolean> {
  if (!IS_WINDOWS) {
    return false;
  }
  if (cachedAdminStatus !== null && !forceRefresh) {
    return cachedAdminStatus;
  }
  // Check the current access token even when the Windows Server service is off.
  const res = await runPowerShell(
    '$identity = [Security.Principal.WindowsIdentity]::GetCurrent(); ' +
    '([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)',
    5000
  );
  const result = res.stdout.trim().toLowerCase();
  cachedAdminStatus = res.code === 0 && (result === 'true' || result === 'false')
    ? result === 'true'
    : (await execCmd('net.exe', ['session'], { timeoutMs: 4000 })).code === 0;
  return cachedAdminStatus;
}

// The portable launcher requests elevation itself, before extracting Electron.
// Installed and ZIP builds use RunAs so existing login items and ASAR upgrades
// work without replacing the executable or changing Windows UAC settings.
export async function elevateOnLaunch(): Promise<ActionResult | undefined> {
  if (!IS_WINDOWS || !app.isPackaged || process.argv.includes('--elevated-relaunch')) return;
  if (await checkIsAdmin()) return;
  const role = process.argv.find(arg => arg === '--role=serverB' || arg === '--role=clientA');
  return relaunchAsAdmin(role === '--role=serverB' ? 'serverB' : role ? 'clientA' : undefined);
}

export async function relaunchAsAdmin(targetRole?: 'serverB' | 'clientA'): Promise<ActionResult> {
  if (!IS_WINDOWS) {
    return {
      ok: false,
      message: '当前非 Windows 环境，无需 UAC 提权。',
    };
  }

  const exePath = process.execPath;
  const args: string[] = [];

  // In dev mode (electron.exe <appPath>), preserve the app path argument
  if (!app.isPackaged && process.argv.length > 1) {
    args.push('"' + app.getAppPath() + '"');
  }
  if (targetRole === 'clientA' || targetRole === 'serverB') args.push('--role=' + targetRole);
  if (process.argv.includes('--autostart')) args.push('--autostart');
  args.push('--elevated-relaunch');

  const escapedExe = exePath.replace(/'/g, "''");
  const escapedArgs = args.map((a) => `'${a.replace(/'/g, "''")}'`).join(', ');

  const psScript = `
    try {
      Start-Process -FilePath '${escapedExe}' -ArgumentList @(${escapedArgs}) -Verb RunAs -ErrorAction Stop
      Write-Output "OK"
    } catch {
      Write-Error $_.Exception.Message
      exit 1
    }
  `;

  // Release single instance lock before launching elevated instance
  app.releaseSingleInstanceLock();
  const res = await runPowerShell(psScript, 120000);
  if (res.code !== 0) {
    // Re-acquire lock if user cancelled UAC prompt
    if (!app.requestSingleInstanceLock()) {
      app.quit();
      return { ok: true, message: '已有其他实例启动' };
    }
    return {
      ok: false,
      message: `管理员提权已取消或失败: ${res.stderr.trim() || '用户拒绝 UAC 请求'}`,
    };
  }

  setTimeout(() => {
    app.quit();
  }, 300);

  return {
    ok: true,
    message: '正在以管理员身份重新启动应用...',
  };
}
