import { app } from 'electron';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { parseSingBoxVersion } from '../../shared/singBoxConfig';
import type { ActionResult, BinaryStatusInfo } from '../../shared/types';
import { logger } from '../logger';
import { execCmd, IS_WINDOWS, runPowerShell } from './shell';

const HYSTERIA_WIN_RELEASE_URL =
  'https://github.com/apernet/hysteria/releases/latest/download/hysteria-windows-amd64.exe';
const HYSTERIA_LINUX_RELEASE_URL =
  'https://github.com/apernet/hysteria/releases/latest/download/hysteria-linux-amd64';

const SINGBOX_LATEST_API_URL =
  'https://api.github.com/repos/SagerNet/sing-box/releases/latest';
const SINGBOX_FALLBACK_WIN_ZIP_URL =
  'https://github.com/SagerNet/sing-box/releases/download/v1.14.6/sing-box-1.14.6-windows-amd64.zip';
const SINGBOX_FALLBACK_LINUX_TAR_URL =
  'https://github.com/SagerNet/sing-box/releases/download/v1.14.6/sing-box-1.14.6-linux-amd64.tar.gz';

const SERVER_HYSTERIA_DIR = 'C:\\ProgramData\\SSHRelayStudio\\bin';

export function getDefaultHysteriaBinaryPath(scope: 'clientA' | 'serverB'): string {
  const filename = IS_WINDOWS ? 'hysteria.exe' : 'hysteria';
  if (scope === 'serverB' && IS_WINDOWS) {
    return path.join(SERVER_HYSTERIA_DIR, filename);
  }
  return path.join(app.getPath('userData'), 'bin', filename);
}

export function resolveHysteriaBinaryPath(
  scope: 'clientA' | 'serverB',
  customPath?: string
): string {
  const custom = (customPath || '').trim();
  if (custom && fs.existsSync(custom)) {
    return custom;
  }

  const defaultPath = getDefaultHysteriaBinaryPath(scope);
  if (fs.existsSync(defaultPath)) {
    return defaultPath;
  }

  // Fallback: check packaged resources/bin if user bundled hysteria.exe manually
  if (app.isPackaged) {
    const filename = IS_WINDOWS ? 'hysteria.exe' : 'hysteria';
    const bundled = path.join(process.resourcesPath, 'bin', filename);
    if (fs.existsSync(bundled)) {
      return bundled;
    }
  }

  return defaultPath;
}

export async function inspectHysteriaBinary(
  scope: 'clientA' | 'serverB',
  customPath?: string
): Promise<BinaryStatusInfo> {
  const binPath = resolveHysteriaBinaryPath(scope, customPath);
  if (!fs.existsSync(binPath)) {
    return {
      installed: false,
      path: binPath,
      version: null,
    };
  }

  const res = await execCmd(binPath, ['version'], { timeoutMs: 5000 });
  const text = `${res.stdout}\n${res.stderr}`.trim();
  const verMatch = text.match(/Version:\s*([^\s\r\n]+)/i) || text.match(/(v\d+\.\d+\.\d+[^\s]*)/i);
  const version = verMatch ? verMatch[1] : res.code === 0 ? 'installed' : null;

  return {
    installed: res.code === 0 || Boolean(version),
    path: binPath,
    version,
  };
}

/**
 * Downloads the official Hysteria 2 single-file binary directly from GitHub Releases
 * (`apernet/hysteria`) and validates it with `hysteria version`.
 */
export async function downloadHysteriaBinary(
  scope: 'clientA' | 'serverB',
  customUrl?: string
): Promise<ActionResult<BinaryStatusInfo>> {
  const targetPath = getDefaultHysteriaBinaryPath(scope);
  const downloadUrl =
    (customUrl || '').trim() ||
    (IS_WINDOWS ? HYSTERIA_WIN_RELEASE_URL : HYSTERIA_LINUX_RELEASE_URL);

  logger.info(scope, `正在从官方源下载 Hysteria 2 QUIC 引擎: ${downloadUrl}`);

  try {
    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
    const tmpPath = `${targetPath}.download`;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 90_000);
    let response: Response;
    try {
      response = await fetch(downloadUrl, {
        redirect: 'follow',
        signal: controller.signal,
        headers: { 'User-Agent': 'SSH-Relay-Studio' },
      });
    } finally {
      clearTimeout(timer);
    }

    if (!response.ok) {
      throw new Error(`HTTP ${response.status} ${response.statusText}`);
    }

    const arrayBuf = await response.arrayBuffer();
    if (arrayBuf.byteLength < 1024 * 1024) {
      throw new Error(`下载的文件体积异常 (${arrayBuf.byteLength} bytes)，可能被网络拦截`);
    }

    fs.writeFileSync(tmpPath, Buffer.from(arrayBuf));
    if (!IS_WINDOWS) {
      fs.chmodSync(tmpPath, 0o755);
    }
    if (fs.existsSync(targetPath)) {
      fs.unlinkSync(targetPath);
    }
    fs.renameSync(tmpPath, targetPath);

    const info = await inspectHysteriaBinary(scope);
    if (!info.installed) {
      throw new Error('二进制校验失败（hysteria version 返回异常）');
    }

    logger.success(
      scope,
      `Hysteria 2 QUIC 引擎下载并校验成功 (${info.version ?? 'unknown'}) -> ${targetPath}`
    );
    return {
      ok: true,
      message: `Hysteria 2 QUIC 引擎已就绪（版本 ${info.version ?? 'latest'}）`,
      data: info,
    };
  } catch (err) {
    const msg = `下载 Hysteria 2 失败: ${(err as Error).message}。若当前网络无法直连 GitHub，请手动下载 hysteria-windows-amd64.exe 后点击「导入本地文件」。`;
    logger.error(scope, msg);
    return { ok: false, message: msg };
  }
}

/**
 * Copies a user-selected local hysteria.exe binary into the managed bin directory and verifies it.
 */
export async function importLocalHysteriaBinary(
  scope: 'clientA' | 'serverB',
  sourceFilePath: string
): Promise<ActionResult<BinaryStatusInfo>> {
  const cleanSrc = sourceFilePath.trim();
  if (!cleanSrc || !fs.existsSync(cleanSrc)) {
    return { ok: false, message: '所选 Hysteria 2 可执行文件不存在' };
  }

  const targetPath = getDefaultHysteriaBinaryPath(scope);
  try {
    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
    if (path.resolve(cleanSrc) !== path.resolve(targetPath)) {
      fs.copyFileSync(cleanSrc, targetPath);
    }
    if (!IS_WINDOWS) {
      fs.chmodSync(targetPath, 0o755);
    }
    const info = await inspectHysteriaBinary(scope);
    if (!info.installed) {
      return {
        ok: false,
        message: '导入的文件未通过 hysteria version 校验，请确认选择的是正确的 Hysteria 2 可执行文件',
      };
    }
    logger.success(scope, `已导入并校验本地 Hysteria 2 引擎 (${info.version}) -> ${targetPath}`);
    return {
      ok: true,
      message: `已成功导入 Hysteria 2（版本 ${info.version}）`,
      data: info,
    };
  } catch (err) {
    const msg = `导入 Hysteria 2 失败: ${(err as Error).message}`;
    logger.error(scope, msg);
    return { ok: false, message: msg };
  }
}

// ===== sing-box (Per-Process Split-TUN Kernel & Server B UDP Port Hopper) =====

export function getDefaultSingBoxBinaryPath(scope: 'clientA' | 'serverB' = 'clientA'): string {
  const filename = IS_WINDOWS ? 'sing-box.exe' : 'sing-box';
  if (scope === 'serverB' && IS_WINDOWS) {
    return path.join(SERVER_HYSTERIA_DIR, filename);
  }
  return path.join(app.getPath('userData'), 'bin', filename);
}

export function resolveSingBoxBinaryPath(
  customPath?: string,
  scope: 'clientA' | 'serverB' = 'clientA'
): string {
  const custom = (customPath || '').trim();
  if (custom && fs.existsSync(custom)) {
    return custom;
  }

  const defaultPath = getDefaultSingBoxBinaryPath(scope);
  if (fs.existsSync(defaultPath)) {
    return defaultPath;
  }

  // If serverB doesn't have its own ProgramData copy yet, check if clientA already downloaded one
  if (scope === 'serverB') {
    const clientCopy = getDefaultSingBoxBinaryPath('clientA');
    if (fs.existsSync(clientCopy)) {
      try {
        fs.mkdirSync(path.dirname(defaultPath), { recursive: true });
        fs.copyFileSync(clientCopy, defaultPath);
        if (!IS_WINDOWS) {
          fs.chmodSync(defaultPath, 0o755);
        }
        return defaultPath;
      } catch {
        return clientCopy;
      }
    }
  }

  if (app.isPackaged) {
    const filename = IS_WINDOWS ? 'sing-box.exe' : 'sing-box';
    const bundled = path.join(process.resourcesPath, 'bin', filename);
    if (fs.existsSync(bundled)) {
      return bundled;
    }
  }

  return defaultPath;
}

export async function inspectSingBoxBinary(
  customPath?: string,
  scope: 'clientA' | 'serverB' = 'clientA'
): Promise<BinaryStatusInfo> {
  const binPath = resolveSingBoxBinaryPath(customPath, scope);
  if (!fs.existsSync(binPath)) {
    return {
      installed: false,
      path: binPath,
      version: null,
    };
  }

  const res = await execCmd(binPath, ['version'], { timeoutMs: 5000 });
  const text = `${res.stdout}\n${res.stderr}`.trim();
  const version = parseSingBoxVersion(text);

  return {
    installed: res.code === 0 || Boolean(version),
    path: binPath,
    version,
  };
}

function findFileRecursive(dir: string, targetFileNameLower: string, maxDepth = 4): string | null {
  if (maxDepth < 0) return null;
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return null;
  }
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isFile() && entry.name.toLowerCase() === targetFileNameLower) {
      return full;
    }
    if (entry.isDirectory()) {
      const found = findFileRecursive(full, targetFileNameLower, maxDepth - 1);
      if (found) return found;
    }
  }
  return null;
}

async function extractSingBoxArchive(archivePath: string, targetExePath: string): Promise<void> {
  const tempExtractDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssh-relay-singbox-'));
  try {
    const lower = archivePath.toLowerCase();
    if (lower.endsWith('.zip')) {
      if (IS_WINDOWS) {
        const escSrc = archivePath.replace(/'/g, "''");
        const escDst = tempExtractDir.replace(/'/g, "''");
        const psRes = await runPowerShell(
          `Expand-Archive -Path '${escSrc}' -DestinationPath '${escDst}' -Force`,
          45_000
        );
        if (psRes.code !== 0) {
          throw new Error(psRes.stderr.trim() || 'PowerShell Expand-Archive 解压失败');
        }
      } else {
        const res = await execCmd('unzip', ['-o', archivePath, '-d', tempExtractDir], {
          timeoutMs: 45_000,
        });
        if (res.code !== 0) {
          throw new Error(res.stderr.trim() || 'unzip 解压失败');
        }
      }
    } else if (lower.endsWith('.tar.gz') || lower.endsWith('.tgz')) {
      const res = await execCmd('tar', ['-xzf', archivePath, '-C', tempExtractDir], {
        timeoutMs: 45_000,
      });
      if (res.code !== 0) {
        throw new Error(res.stderr.trim() || 'tar 解压失败');
      }
    } else {
      throw new Error('不支持的压缩包格式，请选择 sing-box.exe 或官方 .zip 压缩包');
    }

    const expectedFile = IS_WINDOWS ? 'sing-box.exe' : 'sing-box';
    const extractedBin = findFileRecursive(tempExtractDir, expectedFile);
    if (!extractedBin) {
      throw new Error(`压缩包中未找到 ${expectedFile}，请确认是官方 sing-box 发布包`);
    }

    fs.mkdirSync(path.dirname(targetExePath), { recursive: true });
    fs.copyFileSync(extractedBin, targetExePath);
    if (!IS_WINDOWS) {
      fs.chmodSync(targetExePath, 0o755);
    }
  } finally {
    try {
      fs.rmSync(tempExtractDir, { recursive: true, force: true });
    } catch {
      // Ignore cleanup errors
    }
  }
}

async function resolveLatestSingBoxDownloadUrl(): Promise<string> {
  const fallback = IS_WINDOWS ? SINGBOX_FALLBACK_WIN_ZIP_URL : SINGBOX_FALLBACK_LINUX_TAR_URL;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12_000);
  try {
    const res = await fetch(SINGBOX_LATEST_API_URL, {
      redirect: 'follow',
      signal: controller.signal,
      headers: {
        'User-Agent': 'SSH-Relay-Studio',
        Accept: 'application/vnd.github+json',
      },
    });
    if (!res.ok) return fallback;
    const data = (await res.json()) as {
      assets?: Array<{ name?: string; browser_download_url?: string }>;
    };
    const pattern = IS_WINDOWS
      ? /^sing-box-[^-]+-windows-amd64\.zip$/i
      : /^sing-box-[^-]+-linux-amd64\.tar\.gz$/i;
    const asset = (data.assets ?? []).find(
      (a) => typeof a.name === 'string' && pattern.test(a.name) && a.browser_download_url
    );
    return asset?.browser_download_url || fallback;
  } catch {
    return fallback;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Downloads the official sing-box archive from GitHub Releases (`SagerNet/sing-box`),
 * extracts `sing-box.exe` into the managed bin directory, and validates with `sing-box version`.
 */
export async function downloadSingBoxBinary(
  customUrl?: string,
  scope: 'clientA' | 'serverB' = 'clientA'
): Promise<ActionResult<BinaryStatusInfo>> {
  const targetPath = getDefaultSingBoxBinaryPath(scope);
  const downloadUrl = (customUrl || '').trim() || (await resolveLatestSingBoxDownloadUrl());

  logger.info(
    scope,
    `正在从官方源下载 sing-box ${scope === 'serverB' ? 'UDP 端口跳跃转发内核' : '进程级透明代理内核'}: ${downloadUrl}`
  );

  const tempDownloadPath = path.join(
    os.tmpdir(),
    `ssh-relay-singbox-${Date.now()}${downloadUrl.toLowerCase().endsWith('.tar.gz') ? '.tar.gz' : '.zip'}`
  );

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 120_000);
    let response: Response;
    try {
      response = await fetch(downloadUrl, {
        redirect: 'follow',
        signal: controller.signal,
        headers: { 'User-Agent': 'SSH-Relay-Studio' },
      });
    } finally {
      clearTimeout(timer);
    }

    if (!response.ok) {
      throw new Error(`HTTP ${response.status} ${response.statusText}`);
    }

    const arrayBuf = await response.arrayBuffer();
    if (arrayBuf.byteLength < 2 * 1024 * 1024) {
      throw new Error(`下载的文件体积异常 (${arrayBuf.byteLength} bytes)，可能被网络拦截`);
    }

    fs.writeFileSync(tempDownloadPath, Buffer.from(arrayBuf));
    await extractSingBoxArchive(tempDownloadPath, targetPath);

    const info = await inspectSingBoxBinary(undefined, scope);
    if (!info.installed) {
      throw new Error('二进制校验失败（sing-box version 返回异常）');
    }

    logger.success(
      scope,
      `sing-box 内核下载并校验成功 (v${info.version ?? 'unknown'}) -> ${targetPath}`
    );
    return {
      ok: true,
      message: `sing-box 内核已就绪（版本 v${info.version ?? 'latest'}）`,
      data: info,
    };
  } catch (err) {
    const msg = `下载 sing-box 失败: ${(err as Error).message}。若当前网络无法直连 GitHub，可手动从 SagerNet/sing-box Releases 下载 windows-amd64.zip 后点击「导入本地 sing-box」（支持直接选 .zip 或 sing-box.exe）。`;
    logger.error(scope, msg);
    return { ok: false, message: msg };
  } finally {
    try {
      if (fs.existsSync(tempDownloadPath)) fs.unlinkSync(tempDownloadPath);
    } catch {
      // Ignore cleanup errors
    }
  }
}

/**
 * Imports a user-selected local `sing-box.exe` OR official `.zip` release archive,
 * installs it to the managed bin directory, and verifies via `sing-box version`.
 */
export async function importLocalSingBoxBinary(
  sourceFilePath: string,
  scope: 'clientA' | 'serverB' = 'clientA'
): Promise<ActionResult<BinaryStatusInfo>> {
  const cleanSrc = sourceFilePath.trim();
  if (!cleanSrc || !fs.existsSync(cleanSrc)) {
    return { ok: false, message: '所选 sing-box 文件不存在' };
  }

  const targetPath = getDefaultSingBoxBinaryPath(scope);
  try {
    const lower = cleanSrc.toLowerCase();
    if (lower.endsWith('.zip') || lower.endsWith('.tar.gz') || lower.endsWith('.tgz')) {
      await extractSingBoxArchive(cleanSrc, targetPath);
    } else {
      fs.mkdirSync(path.dirname(targetPath), { recursive: true });
      if (path.resolve(cleanSrc) !== path.resolve(targetPath)) {
        fs.copyFileSync(cleanSrc, targetPath);
      }
      if (!IS_WINDOWS) {
        fs.chmodSync(targetPath, 0o755);
      }
    }

    const info = await inspectSingBoxBinary(undefined, scope);
    if (!info.installed) {
      return {
        ok: false,
        message: '导入的文件未通过 sing-box version 校验，请确认选择的是官方 sing-box.exe 或 windows-amd64.zip',
      };
    }

    logger.success(
      scope,
      `已导入并校验本地 sing-box 内核 (v${info.version ?? 'unknown'}) -> ${targetPath}`
    );
    return {
      ok: true,
      message: `已成功导入 sing-box（版本 v${info.version ?? 'latest'}）`,
      data: info,
    };
  } catch (err) {
    const msg = `导入 sing-box 失败: ${(err as Error).message}`;
    logger.error(scope, msg);
    return { ok: false, message: msg };
  }
}

