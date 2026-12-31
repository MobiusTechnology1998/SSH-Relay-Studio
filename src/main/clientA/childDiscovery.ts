import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import { win32 } from 'node:path';
import { createInterface } from 'node:readline';
import { executablePattern } from '../../shared/singBoxConfig';
import type { ChildDiscoveryStatus } from '../../shared/types';
import { buildPowerShellWrapper } from '../platform/shell';
import { ProcessTree, type ProcessRow } from './relatedApps';

// Use events as wake-ups, not as proof of identity. Each snapshot checks the
// actual Windows session, PID, creation time and executable path together.
// No user-supplied process names are interpolated into PowerShell.
export function discoveryScript(ownerPid: number) {
  return buildPowerShellWrapper([
    "$ErrorActionPreference = 'Stop'",
    '$owner = Get-Process -Id ' + ownerPid,
    '$session = $owner.SessionId',
    '$watching = $true',
    'try {',
    '  Register-CimIndicationEvent -Query "SELECT * FROM Win32_ProcessStartTrace WHERE SessionID = $session" -SourceIdentifier RelayStart | Out-Null',
    '} catch { $watching = $false }',
    'while (-not $owner.HasExited) {',
    '  $rows = @(Get-CimInstance -ClassName Win32_Process -Filter "SessionId = $session" -Property ProcessId,ParentProcessId,CreationDate,ExecutablePath |',
    '    Where-Object { $_.ExecutablePath -and $_.CreationDate } | ForEach-Object {',
    '      [pscustomobject]@{id=$_.ProcessId; parent=$_.ParentProcessId; born=$_.CreationDate.ToFileTimeUtc().ToString(); path=$_.ExecutablePath}',
    '    })',
    '  $data = [pscustomobject]@{ watching=$watching; rows=$rows }',
    '  [Console]::WriteLine((ConvertTo-Json -InputObject $data -Compress -Depth 4))',
    '  if ($watching) {',
    '    $wake = Wait-Event -SourceIdentifier RelayStart -Timeout 5',
    '    if ($wake) {',
    '      Start-Sleep -Milliseconds 100',
    '      Remove-Event -SourceIdentifier RelayStart -ErrorAction SilentlyContinue',
    '    }',
    '  } else { Start-Sleep -Seconds 2 }',
    '}',
  ].join('\n'));
}

// sing-box watches the parent directory. Atomic replacement keeps it from
// reading a partial JSON document. An empty list must not match any process.
export function writeChildRules(file: string, paths: string[]) {
  const rules = paths.length ? [{ process_path_regex: paths.map(executablePattern) }] : [];
  const tmp = file + '.tmp';
  try {
    fs.writeFileSync(tmp, JSON.stringify({ version: 3, rules }), { mode: 0o600 });
    fs.renameSync(tmp, file);
  } finally {
    fs.rmSync(tmp, { force: true });
  }
}

export class ChildDiscovery {
  private readonly tree: ProcessTree;
  private worker?: ChildProcess;
  private timeout?: NodeJS.Timeout;
  private retry?: NodeJS.Timeout;
  private state: ChildDiscoveryStatus['state'] = 'starting';
  private paths: string[] = [];

  constructor(
    private readonly file: string,
    private readonly entries: string[],
    private readonly notify: (status: ChildDiscoveryStatus) => void
  ) {
    this.tree = new ProcessTree(new Set(entries));
  }

  private report(state: ChildDiscoveryStatus['state']) {
    this.state = state;
    this.notify({ state, entries: this.entries, children: this.paths.map(p => win32.basename(p)) });
  }

  private update(rows: ProcessRow[], state: ChildDiscoveryStatus['state']) {
    const distinct = new Map<string, string>();
    for (const row of this.tree.update(rows, process.env.SystemRoot)) {
      distinct.set(row.path.toLowerCase(), row.path);
    }
    const paths = [...distinct.values()].sort();
    const changed = paths.length !== this.paths.length || paths.some((p, i) => p !== this.paths[i]);
    if (changed) {
      writeChildRules(this.file, paths);
      this.paths = paths;
    }
    if (changed || this.state !== state) this.report(state);
  }

  start() {
    if (this.worker) return;
    const encoded = Buffer.from(discoveryScript(process.pid), 'utf16le').toString('base64');
    const worker = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-EncodedCommand', encoded], {
      windowsHide: true, stdio: ['ignore', 'pipe', 'ignore'],
    });
    this.worker = worker;
    const lines = createInterface({ input: worker.stdout, crlfDelay: Infinity });
    const restart = () => {
      if (this.worker !== worker) return;
      this.stop();
      try {
        this.update([], 'retrying');
      } catch {
        this.report('error');
      }
      this.retry = setTimeout(() => this.start(), 10000);
    };
    const arm = () => {
      clearTimeout(this.timeout);
      this.timeout = setTimeout(restart, 20000);
    };
    worker.once('error', restart);
    worker.once('exit', restart);
    arm();
    lines.on('line', raw => {
      if (this.worker !== worker || !raw.trim()) return;
      try {
        const data = JSON.parse(raw.trim());
        if (!Array.isArray(data.rows) || typeof data.watching !== 'boolean') return;
        arm();
        this.update(data.rows, data.watching ? 'watching' : 'polling');
      } catch {
        if (this.state !== 'error') this.report('error');
      }
    });
  }

  stop() {
    clearTimeout(this.timeout);
    clearTimeout(this.retry);
    const worker = this.worker;
    this.worker = undefined;
    if (worker && worker.exitCode === null) worker.kill();
  }
}
