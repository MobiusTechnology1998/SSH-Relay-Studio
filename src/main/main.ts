import {
  app,
  BrowserWindow,
  clipboard,
  dialog,
  ipcMain,
  Menu,
  nativeImage,
  powerMonitor,
  shell,
  Tray,
} from 'electron';
import fs from 'fs';
import os from 'os';
import path from 'path';
import type { SshdConfigUpdate } from '../shared/sshConfigParser';
import type {
  AppRole,
  CaptureScope,
  AppSettings,
  BrowserPrefs,
  EnvironmentInfo,
  NodeProfile,
  ProcessTunPrefs,
  ProcessTunTarget,
  ProxiedAppProfile,
  QuicServerConfigInput,
  ServerOverview,
  TunnelStatus,
} from '../shared/types';
import { detectCommonDesktopApps, launchProxiedApp } from './clientA/appLauncher';
import { setAutoStartEnabled } from './clientA/autostart';
import { detectInstalledBrowsers, launchProxyBrowser } from './clientA/browserLauncher';
import { runTunnelDiagnostics } from './clientA/diagnostics';
import {
  generateEd25519KeyPair,
  getKeyPairInfo,
  isHostKeyTrusted,
  runSecurityVerification,
  scanHostKeys,
  trustHostKeys,
} from './clientA/keyManager';
import { discoverRelatedApps } from './clientA/relatedApps';
import { processTunManager } from './clientA/processTunManager';
import { LaunchCapture } from './clientA/launchCapture';
import { launchEntry, liveTarget } from './clientA/entryLauncher';
import { tunnelManager } from './clientA/tunnelManager';
import { logger } from './logger';
import {
  downloadHysteriaBinary,
  downloadSingBoxBinary,
  importLocalHysteriaBinary,
  importLocalSingBoxBinary,
  inspectHysteriaBinary,
  inspectSingBoxBinary,
} from './platform/binaryMgr';
import { checkIsAdmin, elevateOnLaunch, relaunchAsAdmin } from './platform/privilege';
import {
  detectOpenSshVersion,
  IS_WINDOWS,
  resolveOpenSshBinary,
  setCustomOpenSshDir,
} from './platform/shell';
import {
  addAuthorizedKeyToServer,
  deleteAuthorizedKeyFromServer,
  getAuthorizedKeysState,
  resolveAuthorizedKeysPath,
  tightenAuthorizedKeysPermissions,
} from './serverB/authKeysMgr';
import {
  allowFirewallPort,
  disablePort22FirewallRule,
  listSshFirewallRules,
} from './serverB/firewallMgr';
import { detectServerPublicIp, inspectNetworkState } from './serverB/networkMonitor';
import {
  configureSshdFailureRecovery,
  controlSshdService,
  getOpenSshServiceStatus,
  installOpenSshServer,
} from './serverB/opensshService';
import { quicServerMgr } from './serverB/quicServerMgr';
import {
  applySshdConfigUpdate,
  readHostPublicKey,
  readSshdConfigState,
  restoreSshdConfigBackup,
} from './serverB/sshdConfigMgr';
import {
  applyServerSystemTuning,
  getServerSystemTuning,
  getWindowsUpdatePolicy,
  setDisableAutoReboot,
} from './serverB/stabilityMgr';
import { settingsStore } from './store';

let mainWindow: BrowserWindow | null = null;
let tray: Tray | null = null;
let isQuitting = false;
const launchCapture = new LaunchCapture();

function getResourcePath(filename: string): string {
  if (app.isPackaged) {
    const unpacked = path.join(process.resourcesPath, 'resources', filename);
    if (fs.existsSync(unpacked)) return unpacked;
    return path.join(process.resourcesPath, 'app.asar', 'resources', filename);
  }
  return path.join(__dirname, '../../../resources', filename);
}

function loadTrayIcon(status: TunnelStatus, role: AppRole): Electron.NativeImage {
  let file = 'tray-idle.png';
  if (role === 'serverB') {
    file = 'tray-server.png';
  } else if (status.state === 'connected') {
    file = 'tray-connected.png';
  } else if (status.state === 'connecting' || status.state === 'reconnecting') {
    file = 'tray-reconnecting.png';
  } else if (status.state === 'error') {
    file = 'tray-error.png';
  }

  const iconPath = getResourcePath(file);
  if (fs.existsSync(iconPath)) {
    return nativeImage.createFromPath(iconPath);
  }
  const fallbackPath = getResourcePath('icon.png');
  if (fs.existsSync(fallbackPath)) {
    return nativeImage.createFromPath(fallbackPath).resize({ width: 16, height: 16 });
  }
  return nativeImage.createEmpty();
}

function updateTrayUI(): void {
  if (!tray) return;
  const settings = settingsStore.load();
  const status = tunnelManager.getStatus();
  const activeNode = settingsStore.getActiveNode();

  tray.setImage(loadTrayIcon(status, settings.role));

  const stateLabelMap: Record<TunnelStatus['state'], string> = {
    disconnected: '未连接',
    connecting: '连接中...',
    connected: `已连接 (${status.healthyWorkers}/${status.poolSize} 通道 · :${status.localPort})`,
    reconnecting: status.waitingForNetwork ? '等待本机网络恢复' : `自动重连中 (#${status.reconnectCount})`,
    error: '连接异常',
  };

  const tooltip =
    settings.role === 'serverB'
      ? 'SSH Relay Studio — 设备 B（中转端）'
      : `SSH Relay Studio — ${stateLabelMap[status.state]}`;
  tray.setToolTip(tooltip);

  const isRunning =
    status.state === 'connected' ||
    status.state === 'connecting' ||
    status.state === 'reconnecting';

  const menuTemplate: Electron.MenuItemConstructorOptions[] = [
    {
      label: '打开主窗口',
      click: () => showMainWindow(),
    },
    { type: 'separator' },
  ];

  if (settings.role !== 'serverB') {
    const tunStatus = processTunManager.getStatus();
    const tunActive = tunStatus.state === 'running' || tunStatus.state === 'starting';

    menuTemplate.push(
      {
        label: `状态: ${stateLabelMap[status.state]}`,
        enabled: false,
      },
      {
        label: isRunning ? '断开隧道' : `连接隧道${activeNode ? ` (${activeNode.name})` : ''}`,
        enabled: Boolean(activeNode) || isRunning,
        click: async () => {
          if (isRunning) {
            launchCapture.cancel();
            if (processTunManager.isRunning()) {
              await processTunManager.stop();
            }
            await tunnelManager.stop();
          } else if (activeNode) {
            await tunnelManager.start(activeNode);
          }
        },
      },
      {
        label: tunActive
          ? (tunStatus.scope === 'system' ? '停止系统全局代理' : '停止自动捕获')
          : '开启自动捕获',
        enabled: tunActive || status.state === 'connected',
        click: async () => {
          if (tunActive) {
            await processTunManager.stop();
          } else {
            await applyCapture('selected');
          }
        },
      },
      {
        label: '无感平滑热轮换',
        enabled: status.state === 'connected',
        click: async () => {
          await tunnelManager.rotateAllGracefully();
        },
      },
      {
        label: '立即重连',
        enabled: Boolean(activeNode),
        click: async () => {
          if (isRunning) {
            await tunnelManager.reconnectNow();
          } else if (activeNode) {
            await tunnelManager.start(activeNode);
          }
        },
      },
      {
        label: '启动独立代理浏览器',
        enabled: status.state === 'connected',
        click: () => {
          const live = liveTarget(tunnelManager.getStatus());
          if (live) {
            void launchProxyBrowser(live, settings.browser, tunnelManager.getStatus().fallbackActive);
          }
        },
      },
      { type: 'separator' }
    );
  }

  menuTemplate.push({
    label: '彻底退出（停止隧道）',
    click: async () => {
      isQuitting = true;
      launchCapture.cancel();
      await processTunManager.stop(true);
      await tunnelManager.stop(true);
      app.quit();
    },
  });

  tray.setContextMenu(Menu.buildFromTemplate(menuTemplate));
}

function showMainWindow(): void {
  if (!mainWindow) {
    createMainWindow(false);
    return;
  }
  if (mainWindow.isMinimized()) mainWindow.restore();
  mainWindow.show();
  mainWindow.focus();
}

function createMainWindow(startHidden = false): void {
  const iconPath = getResourcePath('icon.png');
  mainWindow = new BrowserWindow({
    width: 1180,
    height: 780,
    minWidth: 960,
    minHeight: 660,
    show: !startHidden,
    title: 'SSH Relay Studio',
    icon: fs.existsSync(iconPath) ? iconPath : undefined,
    autoHideMenuBar: true,
    backgroundColor: '#f6f8fa',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: false,
    },
  });

  const devUrl = !app.isPackaged && process.env.VITE_DEV_SERVER_URL;
  if (devUrl) {
    mainWindow.loadURL(devUrl);
  } else {
    mainWindow.loadFile(path.join(__dirname, '../../../dist/renderer/index.html'));
  }

  mainWindow.on('close', (e) => {
    const settings = settingsStore.load();
    if (!isQuitting && settings.minimizeToTray && tray) {
      e.preventDefault();
      mainWindow?.hide();
    }
  });

  mainWindow.on('closed', () => {
    mainWindow = null;
  });
}

function createTray(): void {
  try {
    const settings = settingsStore.load();
    const status = tunnelManager.getStatus();
    tray = new Tray(loadTrayIcon(status, settings.role));
    tray.on('double-click', () => showMainWindow());
    tray.on('click', () => showMainWindow());
    updateTrayUI();
  } catch (err) {
    logger.warn('system', `系统托盘初始化失败: ${(err as Error).message}`);
  }
}

// Scope is an explicit action, not a sticky setting. Never start global
// capture from an ordinary tray action or a pending settings change.
async function applyCapture(scope: CaptureScope, expectedNodeId?: string) {
  const status = tunnelManager.getStatus();
  const target = liveTarget(status, tunnelManager.getRelayHost());
  if (!target || (expectedNodeId && expectedNodeId !== status.nodeId)) {
    return { ok: false, message: '隧道未就绪或节点发生变化，请先确认连接。' };
  }
  const prefs = { ...settingsStore.load().processTun, scope: scope === 'system' ? 'system' as const : 'selected' as const };
  return processTunManager.start(target, prefs, status.fallbackActive);
}

function registerIpcHandlers(): void {
  // ===== App & Environment =====
  ipcMain.handle('app:getEnvInfo', async (): Promise<EnvironmentInfo> => {
    const settings = settingsStore.load();
    setCustomOpenSshDir(settings.customOpenSshDir);
    tunnelManager.setCustomHysteriaPath(settings.customHysteriaPath);

    const [isAdmin, sshClientVersion, hysteriaClient, singBoxClient] = await Promise.all([
      checkIsAdmin(),
      detectOpenSshVersion('ssh'),
      inspectHysteriaBinary('clientA', settings.customHysteriaPath),
      inspectSingBoxBinary(settings.processTun.customSingBoxPath),
    ]);
    const sshPath = resolveOpenSshBinary('ssh');
    const sshClientAvailable = IS_WINDOWS ? fs.existsSync(sshPath) || sshPath === 'ssh.exe' : true;
    return {
      platform: process.platform,
      isWindows: IS_WINDOWS,
      isAdmin,
      hostname: os.hostname(),
      username: os.userInfo().username,
      appVersion: app.getVersion(),
      userDataDir: app.getPath('userData'),
      sshClientAvailable,
      sshClientPath: sshPath,
      sshClientVersion,
      hysteriaClient,
      singBoxClient,
    };
  });

  ipcMain.handle('app:getSettings', () => settingsStore.load());

  ipcMain.handle('app:updateSettings', (_e, patch: Partial<AppSettings>) => {
    const updated = settingsStore.update(patch);
    if (!updated.autoConnectOnLaunch || !updated.autoCaptureOnLaunch ||
        (patch.activeNodeId !== undefined && patch.activeNodeId !== tunnelManager.getStatus().nodeId)) {
      launchCapture.cancel();
    }
    setCustomOpenSshDir(updated.customOpenSshDir);
    tunnelManager.setCustomHysteriaPath(updated.customHysteriaPath);
    updateTrayUI();
    return updated;
  });

  ipcMain.handle('app:setRole', async (_e, role: AppRole) => {
    if (role !== 'clientA') {
      launchCapture.cancel();
      await processTunManager.stop(true);
    }
    const updated = settingsStore.update({ role });
    logger.info(
      'system',
      `切换应用角色 -> ${role === 'clientA' ? '设备 A（使用端）' : role === 'serverB' ? '设备 B（中转端）' : '未选择'}`
    );
    updateTrayUI();
    return updated;
  });

  ipcMain.handle('app:relaunchAsAdmin', (_e, targetRole: 'serverB' | 'clientA' = 'serverB') =>
    relaunchAsAdmin(targetRole)
  );

  ipcMain.handle('app:copyText', (_e, text: string) => {
    clipboard.writeText(text);
    return true;
  });

  ipcMain.handle(
    'app:selectFile',
    async (_e, title: string, filters?: Array<{ name: string; extensions: string[] }>) => {
      if (!mainWindow) return null;
      const result = await dialog.showOpenDialog(mainWindow, {
        title,
        properties: ['openFile'],
        filters,
      });
      if (result.canceled || result.filePaths.length === 0) return null;
      return result.filePaths[0];
    }
  );

  ipcMain.handle('app:selectDirectory', async (_e, title: string) => {
    if (!mainWindow) return null;
    const result = await dialog.showOpenDialog(mainWindow, {
      title,
      properties: ['openDirectory'],
    });
    if (result.canceled || result.filePaths.length === 0) return null;
    return result.filePaths[0];
  });

  ipcMain.handle('app:openExternal', async (_e, url: string) => {
    await shell.openExternal(url);
  });

  // ===== Logs =====
  ipcMain.handle('logs:get', () => logger.getAll());
  ipcMain.handle('logs:clear', () => {
    logger.clear();
  });

  // ===== Client A: Tunnel =====
  ipcMain.handle('clientA:getTunnelStatus', () => tunnelManager.getStatus());

  ipcMain.handle('clientA:startTunnel', async (_e, nodeId?: string) => {
    const settings = settingsStore.load();
    setCustomOpenSshDir(settings.customOpenSshDir);
    tunnelManager.setCustomHysteriaPath(settings.customHysteriaPath);
    const targetNode = nodeId
      ? settings.nodes.find((n) => n.id === nodeId)
      : settingsStore.getActiveNode();
    if (!targetNode) {
      return { ok: false, message: '请先添加一个中转节点（设备 B）' };
    }
    if (settings.activeNodeId !== targetNode.id) {
      settingsStore.update({ activeNodeId: targetNode.id });
    }
    return tunnelManager.start(targetNode);
  });

  ipcMain.handle('clientA:stopTunnel', async () => {
    launchCapture.cancel();
    if (processTunManager.isRunning()) {
      await processTunManager.stop();
    }
    return tunnelManager.stop();
  });
  ipcMain.handle('clientA:reconnectTunnel', () => tunnelManager.reconnectNow());
  ipcMain.handle('clientA:rotatePool', () => tunnelManager.rotateAllGracefully());
  ipcMain.handle('clientA:killOrphanSsh', () => tunnelManager.killOrphanSshProcesses());

  // ===== Client A: Per-Process Split-TUN (sing-box) =====
  ipcMain.handle('clientA:discoverRelatedApps', () => discoverRelatedApps());
  ipcMain.handle('clientA:inspectLogin', () => processTunManager.inspectLogin());
  ipcMain.handle('clientA:getProcessTunStatus', () => processTunManager.getStatus());

  ipcMain.handle('clientA:startProcessTun', (_e, nodeId?: string, scope: CaptureScope = 'selected') =>
    applyCapture(scope, nodeId));
  ipcMain.handle('clientA:stopProcessTun', () => {
    launchCapture.cancel();
    return processTunManager.stop();
  });
  ipcMain.handle('clientA:reloadProcessTun', (_e, nodeId?: string, scope?: CaptureScope) =>
    applyCapture(scope ?? processTunManager.getStatus().scope ?? 'selected', nodeId));
  ipcMain.handle('clientA:launchEntry', (_e, id: string) =>
    launchEntry(id, settingsStore.load(), () => tunnelManager.getStatus(), () => processTunManager.isRunning()));

  ipcMain.handle(
    'clientA:previewProcessTunConfig',
    (
      _e,
      node: ProcessTunTarget,
      prefs?: ProcessTunPrefs
    ) => {
      const effectivePrefs = prefs ?? settingsStore.load().processTun;
      return processTunManager.previewConfig(
        liveTarget(tunnelManager.getStatus(), tunnelManager.getRelayHost()) ?? node,
        effectivePrefs,
        tunnelManager.getStatus().fallbackActive
      );
    }
  );

  // ===== Client A: Keys & Security =====
  ipcMain.handle('clientA:getKeyPairInfo', (_e, customPath?: string) => getKeyPairInfo(customPath));
  ipcMain.handle('clientA:generateKeyPair', (_e, forceOverwrite = false) =>
    generateEd25519KeyPair(forceOverwrite)
  );
  ipcMain.handle('clientA:isHostKeyTrusted', (_e, host: string, port: number) =>
    isHostKeyTrusted(host, port)
  );
  ipcMain.handle('clientA:scanHostKeys', (_e, host: string, port: number) =>
    scanHostKeys(host, port)
  );
  ipcMain.handle(
    'clientA:trustHostKeys',
    (_e, host: string, port: number, entries: Array<{ keyType: string; keyData: string }>) =>
      trustHostKeys(host, port, entries)
  );
  ipcMain.handle('clientA:runSecurityVerification', (_e, node: NodeProfile) =>
    runSecurityVerification(node)
  );

  // ===== Client A: Browser, Diagnostics, Engines, AutoStart =====
  ipcMain.handle('clientA:detectBrowsers', () => detectInstalledBrowsers());
  ipcMain.handle(
    'clientA:launchProxyBrowser',
    (_e, _node: ProcessTunTarget, prefs: BrowserPrefs) => {
      const status = tunnelManager.getStatus();
      const target = liveTarget(status);
      if (!target) return { ok: false, message: '请先连接隧道。' };
      return launchProxyBrowser(target, prefs, status.fallbackActive);
    }
  );
  ipcMain.handle('clientA:detectDesktopApps', () => detectCommonDesktopApps());
  ipcMain.handle(
    'clientA:launchProxiedApp',
    (_e, appProfile: ProxiedAppProfile) => {
      const status = tunnelManager.getStatus();
      const target = liveTarget(status);
      if (!target) return { ok: false, message: '请先连接隧道。' };
      if (processTunManager.isRunning()) return { ok: false, message: '请先停止透明代理，再单独启动。' };
      return launchProxiedApp(appProfile, target, status.fallbackActive);
    }
  );
  ipcMain.handle(
    'clientA:runDiagnostics',
    (_e, node: Pick<NodeProfile, 'mode' | 'localPort'>, targetUrl?: string) =>
      runTunnelDiagnostics(node, targetUrl)
  );
  ipcMain.handle('clientA:setAutoStart', (_e, enabled: boolean) => {
    settingsStore.update({ autoStart: enabled });
    return setAutoStartEnabled(enabled);
  });
  ipcMain.handle(
    'engine:downloadHysteria',
    (_e, scope: 'clientA' | 'serverB', customUrl?: string) =>
      downloadHysteriaBinary(scope, customUrl)
  );
  ipcMain.handle(
    'engine:importHysteria',
    (_e, scope: 'clientA' | 'serverB', filePath: string) =>
      importLocalHysteriaBinary(scope, filePath)
  );
  ipcMain.handle(
    'engine:downloadSingBox',
    (_e, customUrl?: string, scope: 'clientA' | 'serverB' = 'clientA') =>
      downloadSingBoxBinary(customUrl, scope)
  );
  ipcMain.handle(
    'engine:importSingBox',
    (_e, filePath: string, scope: 'clientA' | 'serverB' = 'clientA') =>
      importLocalSingBoxBinary(filePath, scope)
  );

  // ===== Server B =====
  ipcMain.handle('serverB:getOverview', async (_e, forceRefresh = false): Promise<ServerOverview> => {
    const settings = settingsStore.load();
    setCustomOpenSshDir(settings.customOpenSshDir);
    const config = readSshdConfigState();
    const [
      service,
      authorizedKeys,
      firewallRules,
      updatePolicy,
      systemTuning,
      quicServer,
      network,
      detectedPublicIp,
    ] = await Promise.all([
      getOpenSshServiceStatus(),
      getAuthorizedKeysState(
        settings.serverPrefs.useAdminAuthorizedKeys,
        settings.serverPrefs.customAuthorizedKeysPath
      ),
      listSshFirewallRules(),
      getWindowsUpdatePolicy(),
      getServerSystemTuning(),
      quicServerMgr.getStatus(settings.customHysteriaPath),
      inspectNetworkState(config.port),
      detectServerPublicIp(Boolean(forceRefresh)),
    ]);

    return {
      service,
      config,
      authorizedKeys,
      firewallRules,
      updatePolicy,
      systemTuning,
      quicServer,
      listeningPorts: network.listeningPorts,
      activeConnections: network.activeConnections,
      detectedPublicIp,
      localIps: network.localIps,
      hostPublicKey: readHostPublicKey(),
    };
  });

  ipcMain.handle('serverB:installOpenSsh', () => installOpenSshServer());
  ipcMain.handle('serverB:controlSshd', (_e, action: 'start' | 'stop' | 'restart') =>
    controlSshdService(action)
  );
  ipcMain.handle('serverB:configureFailureRecovery', () => configureSshdFailureRecovery());
  ipcMain.handle('serverB:applySshdConfig', (_e, update: SshdConfigUpdate) =>
    applySshdConfigUpdate(update)
  );
  ipcMain.handle('serverB:restoreSshdConfigBackup', () => restoreSshdConfigBackup());

  ipcMain.handle(
    'serverB:addAuthorizedKey',
    (_e, publicKeyText: string, labelComment?: string) => {
      const { useAdminAuthorizedKeys, customAuthorizedKeysPath } =
        settingsStore.load().serverPrefs;
      return addAuthorizedKeyToServer(
        useAdminAuthorizedKeys,
        customAuthorizedKeysPath,
        publicKeyText,
        labelComment
      );
    }
  );

  ipcMain.handle('serverB:removeAuthorizedKey', (_e, keyData: string) => {
    const { useAdminAuthorizedKeys, customAuthorizedKeysPath } = settingsStore.load().serverPrefs;
    return deleteAuthorizedKeyFromServer(
      useAdminAuthorizedKeys,
      customAuthorizedKeysPath,
      keyData
    );
  });

  ipcMain.handle('serverB:tightenKeyPermissions', () => {
    const { useAdminAuthorizedKeys, customAuthorizedKeysPath } = settingsStore.load().serverPrefs;
    const { filePath } = resolveAuthorizedKeysPath(
      useAdminAuthorizedKeys,
      customAuthorizedKeysPath
    );
    return tightenAuthorizedKeysPermissions(filePath);
  });

  ipcMain.handle('serverB:allowFirewallPort', (_e, port: number) => allowFirewallPort(port));
  ipcMain.handle('serverB:disablePort22Firewall', () => disablePort22FirewallRule());
  ipcMain.handle('serverB:setDisableAutoReboot', (_e, disable: boolean) =>
    setDisableAutoReboot(disable)
  );
  ipcMain.handle('serverB:applySystemTuning', () => applyServerSystemTuning());
  ipcMain.handle('serverB:deployQuicServer', (_e, cfg: QuicServerConfigInput) => {
    const settings = settingsStore.load();
    return quicServerMgr.deployAndStart(cfg, settings.customHysteriaPath);
  });
  ipcMain.handle('serverB:stopQuicServer', () => quicServerMgr.stop());
  ipcMain.handle('serverB:configureQuicStartupTask', () => {
    const settings = settingsStore.load();
    return quicServerMgr.configureStartupTask(settings.customHysteriaPath);
  });
}

// Single-instance lock
const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => {
    if (mainWindow || tray) showMainWindow();
  });

  app.whenReady().then(async () => {
    const elevation = await elevateOnLaunch();
    if (elevation?.ok) return;
    if (elevation) logger.warn('system', '未获得管理员权限，将以普通权限运行。透明代理需要管理员权限。');

    // Handle CLI arguments (--role=serverB, --autostart)
    const roleArg = process.argv.find((a) => a.startsWith('--role='));
    if (roleArg) {
      const requested = roleArg.split('=')[1];
      if (requested === 'serverB' || requested === 'clientA') {
        settingsStore.update({ role: requested });
      }
    }

    const isAutoStartLaunch = process.argv.includes('--autostart');
    const settings = settingsStore.load();
    setCustomOpenSshDir(settings.customOpenSshDir);
    tunnelManager.setCustomHysteriaPath(settings.customHysteriaPath);

    registerIpcHandlers();
    createMainWindow(isAutoStartLaunch && settings.minimizeToTray);
    createTray();

    // Proactively verify or rebuild tunnel on OS wake from sleep/hibernate
    powerMonitor.on('resume', () => {
      tunnelManager.handleSystemResume();
      processTunManager.handleSystemResume(() => {
        const status = tunnelManager.getStatus();
        return { target: liveTarget(status, tunnelManager.getRelayHost()), fallbackActive: status.fallbackActive };
      });
    });

    // Forward live tunnel status & logs to renderer + tray
    tunnelManager.subscribe((status) => {
      updateTrayUI();
      if (mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.webContents.send('clientA:tunnelStatus', status);
      }
      if (status.state === 'error' && processTunManager.isRunning()) {
        logger.warn('clientA', '隧道异常，正在停止透明代理并恢复系统路由。');
        void processTunManager.stop(true);
      }
      const launchNode = launchCapture.take(status, settingsStore.load());
      if (launchNode && !isQuitting && !processTunManager.isRunning()) {
        logger.info('clientA', '启动连接已就绪，正在按已选应用开启透明代理。');
        void applyCapture('selected', launchNode).then(result => {
          if (!result.ok && !result.cancelled) logger.warn('clientA', '透明代理未自动开启 · ' + result.message);
        }).catch(error => logger.error('clientA', '透明代理启动异常 · ' + (error as Error).message));
      }
      // Keep running per-process TUN synchronized if tunnel port/mode/engine changes
      if (status.state === 'connected' && processTunManager.getStatus().state === 'running') {
        const tunSt = processTunManager.getStatus();
        const host = tunnelManager.getRelayHost();
        const effectiveEngine = status.fallbackActive ? 'openssh' : status.activeEngine;
        if (
          processTunManager.getRelayHost() !== host ||
          tunSt.targetLocalPort !== status.localPort ||
          tunSt.targetMode !== status.mode ||
          tunSt.targetEngine !== effectiveEngine
        ) {
          const applied = processTunManager.getAppliedPrefs();
          if (!applied) return;
          void processTunManager.reload(
            {
              host,
              mode: status.mode,
              localPort: status.localPort,
              engine: status.activeEngine,
            },
            applied,
            status.fallbackActive
          );
        }
      }
    });

    processTunManager.subscribe((tunStatus) => {
      updateTrayUI();
      if (mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.webContents.send('clientA:processTunStatus', tunStatus);
      }
    });

    logger.subscribe((entry) => {
      if (mainWindow && !mainWindow.isDestroyed()) {
        mainWindow.webContents.send('logs:entry', entry);
      }
    });

    logger.info('system', `SSH Relay Studio v${app.getVersion()} 已启动 (${process.platform})`);

    // Auto-connect active node on Device A if enabled
    if (settings.role === 'clientA' && settings.autoConnectOnLaunch) {
      const activeNode = settingsStore.getActiveNode();
      if (activeNode) {
        if (!elevation) launchCapture.arm(activeNode.id, settings);
        logger.info('clientA', `触发启动自动连接节点: ${activeNode.name}`);
        const result = await tunnelManager.start(activeNode);
        if (!result.ok && !result.cancelled) launchCapture.cancel();
      }
    }
  });

  app.on('before-quit', async () => {
    isQuitting = true;
    launchCapture.cancel();
    await processTunManager.stop(true);
    await tunnelManager.stop(true);
  });

  app.on('window-all-closed', () => {
    if (process.platform !== 'darwin') {
      app.quit();
    }
  });
}
