import { spawn } from 'child_process';
import { createLineSplitter } from '../../shared/hysteriaLogParser';
import { DEFAULT_PROCESS_TUN_INTERFACE } from '../../shared/singBoxConfig';
import { buildPowerShellWrapper, IS_WINDOWS } from '../platform/shell';

export type NetworkChange = 'offline' | 'restored' | 'changed' | 'online' | 'unknown';

// Use the existing Windows connectivity assessment only as a positive hint.
// NCSI can fail on a working network, so it must never suspend a tunnel.
export function networkScript(owner: number) {
  return buildPowerShellWrapper(`
$ErrorActionPreference = 'Stop'
$owner = Get-Process -Id ${owner}
$nlm = $null
try {
  $nlm = [Activator]::CreateInstance([type]::GetTypeFromCLSID([guid]'DCB00C01-570F-4A9B-8D69-199FDBA5723B'))
} catch {}
do {
  try {
    $localOnly = $false
    $paths = foreach ($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
      if ($nic.OperationalStatus -ne 'Up' -or $nic.NetworkInterfaceType -eq 'Loopback' -or
          $nic.Name -eq '${DEFAULT_PROCESS_TUN_INTERFACE}' -or $nic.Description -eq 'sing-tun Tunnel') { continue }
      $props = $nic.GetIPProperties()
      if (-not $props.GatewayAddresses.Count) {
        foreach ($item in $props.UnicastAddresses) {
          if (-not $item.Address.IsIPv6LinkLocal -and $item.Address.ToString() -notlike '169.254.*') {
            $localOnly = $true
          }
        }
      }
      foreach ($gw in $props.GatewayAddresses) {
        $family = $gw.Address.AddressFamily
        foreach ($item in $props.UnicastAddresses) {
          $ip = $item.Address
          if ($ip.AddressFamily -ne $family -or $ip.IsIPv6LinkLocal -or
              $ip.ToString() -like '169.254.*' -or $item.DuplicateAddressDetectionState -ne 'Preferred') { continue }
          if ($family -eq 'InterNetworkV6' -and $item.SuffixOrigin -eq 'Random') {
            $nic.Id + '/' + $gw.Address.ToString() + '/v6'
            continue
          }
          $nic.Id + '/' + $gw.Address.ToString() + '/' + $ip.ToString()
        }
      }
    }
    $internet = 0
    try { if ($nlm -and $nlm.IsConnectedToInternet) { $internet = 1 } } catch {}
    if (-not $paths -and $localOnly) { [Console]::WriteLine('local') }
    else { [Console]::WriteLine('net|' + $internet + '|' + (($paths | Sort-Object -Unique) -join ',')) }
  } catch { [Console]::WriteLine('unknown') }
} while (-not $owner.WaitForExit(1000))
`);
}

// Two matching observations suppress DHCP churn. Keep the last good baseline
// across unknown reads. Never treat a failed observer as proof of an outage.
export class NetworkChanges {
  private current?: string;
  private candidate?: string;
  private internet = false;
  private misses = 0;
  private routed = false;

  sample(line: string): NetworkChange | undefined {
    // A session started on a LAN with no gateway can still reach its relay.
    // Only interpret loss of the gateway after observing a routed network.
    if (line === 'local') {
      line = this.routed ? 'net|0|' : 'net|0|local';
    }
    const match = /^net\|([01])\|(.*)$/.exec(line);
    if (!match) {
      this.candidate = undefined;
      if (++this.misses === 3 && this.current === '') {
        this.current = undefined;
        return 'unknown';
      }
      return;
    }
    this.misses = 0;
    const [, flag, path] = match;
    if (this.candidate !== path) {
      this.candidate = path;
      return;
    }
    const previous = this.current;
    const wasOnline = this.internet;
    this.internet = flag === '1';
    this.current = path;
    if (path && path !== 'local') this.routed = true;
    if (!path) return previous === '' ? undefined : 'offline';
    if (previous === '') return 'restored';
    if (previous !== undefined && previous !== path) return 'changed';
    if (previous && !wasOnline && this.internet) return 'online';
  }
}

export function watchNetwork(notify: (event: NetworkChange) => void): () => void {
  if (!IS_WINDOWS) return () => {};
  const changes = new NetworkChanges();
  const encoded = Buffer.from(networkScript(process.pid), 'utf16le').toString('base64');
  const child = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded], {
    windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'],
  });
  let stopped = false;
  const failed = () => {
    if (stopped) return;
    stopped = true;
    clearInterval(watchdog);
    child.kill();
    notify('unknown');
  };
  let missedIntervals = 0;
  const watchdog = setInterval(() => {
    // Count missed heartbeats, not wall time spent asleep.
    if (++missedIntervals >= 4) failed();
  }, 5000);
  const lines = createLineSplitter(line => {
    if (stopped) return;
    missedIntervals = 0;
    const event = changes.sample(line);
    if (event) notify(event);
  });
  child.stdout.on('data', (data: Buffer) => lines.push(data.toString('utf8')));
  child.once('error', failed);
  child.once('exit', failed);
  return () => {
    stopped = true;
    clearInterval(watchdog);
    if (child.exitCode === null) child.kill();
  };
}
