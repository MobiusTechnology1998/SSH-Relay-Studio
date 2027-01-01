import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it, vi } from 'vitest';
import { LaunchCapture } from '../src/main/clientA/launchCapture';
import { getDefaultSettings } from '../src/main/store';
import { DashboardCapture } from '../src/renderer/pages/clientA/ClientDashboard';
import type { EnvironmentInfo, ProcessTunStatus, TunnelStatus } from '../src/shared/types';

vi.mock('electron', () => ({ app: {} }));

const settings = { ...getDefaultSettings(), role: 'clientA' as const };
const connected = { nodeId: 'first', state: 'connected', healthyWorkers: 1 } as TunnelStatus;
const connecting = { ...connected, state: 'connecting' as const, healthyWorkers: 0 };

describe('launch sequence', () => {
  it('enables both launch actions by default but does not change Windows login preferences', () => {
    expect(settings).toMatchObject({ autoConnectOnLaunch: true, autoCaptureOnLaunch: true, autoStart: false });
  });

  it('waits through DHCP and fallback and consumes the first healthy connection only once', () => {
    const launch = new LaunchCapture();
    launch.arm('first', settings);
    expect(launch.take(connecting, settings)).toBeUndefined();
    expect(launch.take({ ...connecting, state: 'reconnecting', waitingForNetwork: true }, settings)).toBeUndefined();
    expect(launch.take({ ...connected, healthyWorkers: 0 }, settings)).toBeUndefined();
    expect(launch.take({ ...connected, fallbackActive: true }, settings)).toBe('first');
    expect(launch.take(connected, settings)).toBeUndefined();
    expect(launch.take(connecting, settings)).toBeUndefined();
    expect(launch.take(connected, settings)).toBeUndefined();
  });

  it.each([{ role: 'serverB' as const }, { role: 'unset' as const },
    { autoConnectOnLaunch: false }, { autoCaptureOnLaunch: false }])('honors preference %o', patch => {
    const launch = new LaunchCapture();
    launch.arm('first', { ...settings, ...patch });
    expect(launch.take(connected, settings)).toBeUndefined();
    launch.arm('first', settings);
    expect(launch.take(connected, { ...settings, ...patch })).toBeUndefined();
    expect(launch.take(connected, settings)).toBeUndefined();
  });

  it('discards pending startup on manual stop, failure or node change', () => {
    const launch = new LaunchCapture();
    for (const patch of [{ state: 'error' as const }, { state: 'disconnected' as const }, { nodeId: 'other' }]) {
      launch.arm('first', settings);
      expect(launch.take({ ...connected, ...patch }, settings)).toBeUndefined();
      expect(launch.take(connected, settings)).toBeUndefined();
    }
    launch.arm('first', settings);
    launch.cancel();
    expect(launch.take(connected, settings)).toBeUndefined();
  });
});

describe('dashboard capture controls', () => {
  function render(tun: Partial<ProcessTunStatus>, tunnel = connected, admin = true, installed = true) {
    const env = { isWindows: true, isAdmin: admin, singBoxClient: { installed } } as EnvironmentInfo;
    return renderToStaticMarkup(<DashboardCapture envInfo={env} settings={settings}
      tunnelStatus={tunnel} processTunStatus={tun as ProcessTunStatus} onNotify={vi.fn()} onNavigate={vi.fn()} />);
  }

  it('enables capture on a ready tunnel and offers setup when prerequisites are missing', () => {
    expect(render({ state: 'stopped' })).toContain('开启透明代理');
    expect(render({ state: 'stopped' })).not.toContain('disabled');
    expect(render({ state: 'stopped' }, connecting)).toContain('disabled');
    expect(render({ state: 'stopped' }, connected, false)).toContain('以管理员身份重启');
    expect(render({ state: 'stopped' }, connected, true, false)).toContain('安装 sing-box');
  });

  it('keeps cancel and stop accessible while the tunnel is reconnecting', () => {
    const starting = render({ state: 'starting', startupDetail: '等待网卡' }, connecting);
    expect(starting).toContain('取消启动');
    expect(starting).toContain('等待网卡');
    const global = render({ state: 'running', scope: 'system' }, connecting);
    expect(global).toContain('系统全局');
    expect(global).toContain('停止透明代理');
    expect(global).not.toContain('disabled');
  });
});
