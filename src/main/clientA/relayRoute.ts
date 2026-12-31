import { isIP } from 'node:net';
import { runPowerShell } from '../platform/shell';

// A generated route exclusion describes intent. Ask Windows which interface
// it actually selected after the TUN adapter came up, without changing routes.
export async function checkRelayRoute(
  exclusion: string,
  tunName: string
): Promise<{ warning: boolean; message: string }> {
  const address = exclusion.split('/')[0];
  const unknown = { warning: true, message: '无法核验 Windows 中转路由，请检查到设备 B 的出站网卡。' };
  if (!isIP(address) || address.includes('%')) return unknown;
  const result = await runPowerShell(
    `Find-NetRoute -RemoteIPAddress '${address}' -ErrorAction Stop | ` +
      'Where-Object { $_.DestinationPrefix } | Select-Object -First 1 -ExpandProperty InterfaceAlias',
    8000
  );
  const name = result.stdout.trim();
  if (result.code !== 0 || !name) return unknown;
  const conflict = name.toLowerCase() === tunName.toLowerCase();
  return {
    warning: conflict,
    message: `中转路由核验：${address} → ${name}` +
      (conflict ? '，中转连接仍经过本机 TUN，可能导致独立代理浏览器超时。' : '，未经过本机 TUN。'),
  };
}
