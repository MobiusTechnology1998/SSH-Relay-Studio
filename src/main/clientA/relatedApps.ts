import { win32 } from 'node:path';
import type { ActionResult, RelatedApp } from '../../shared/types';
import { PROTECTED_RELAY_PROCESS_NAMES } from '../../shared/singBoxConfig';
import { runPowerShell } from '../platform/shell';

// One snapshot, limited to this Windows session. No command lines, URLs or
// environment variables. A callback listener can survive its launching parent.
const snapshot = [
  "$ErrorActionPreference = 'Stop'",
  '$session = (Get-Process -Id $PID).SessionId',
  '$listeners = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |',
  "  Where-Object { $_.LocalAddress -in @('127.0.0.1','::1') -and $_.LocalPort -in @(1455,1457) } |",
  '  Select-Object -ExpandProperty OwningProcess)',
  '$rows = @(Get-CimInstance -ClassName Win32_Process -Filter "SessionId = $session" -Property ProcessId,ParentProcessId,CreationDate,ExecutablePath |',
  '  Where-Object { $_.ExecutablePath -and $_.CreationDate } | ForEach-Object {',
  '    [pscustomobject]@{ id=$_.ProcessId; parent=$_.ParentProcessId; born=$_.CreationDate.ToFileTimeUtc().ToString(); path=$_.ExecutablePath; listener=($listeners -contains $_.ProcessId) }',
  '  })',
  'ConvertTo-Json -InputObject $rows -Compress',
].join('\n');

export type ProcessRow = { id: number; parent: number; born: string; path: string; listener?: boolean };

const skip = new Set([
  ...PROTECTED_RELAY_PROCESS_NAMES.map(name => name.toLowerCase()),
  'msedge.exe', 'msedgewebview2.exe', 'chrome.exe', 'firefox.exe', 'brave.exe', 'opera.exe',
  'explorer.exe', 'conhost.exe', 'rundll32.exe',
  'wscript.exe', 'cscript.exe',
]);

// These can be intermediate launchers. Never route the shared runtime itself
// just because one of its instances is running for the selected app.
const shells = new Set(['cmd.exe', 'powershell.exe', 'pwsh.exe']);
const sharedRuntimes = new Set([
  ...shells,
  'node.exe', 'python.exe', 'pythonw.exe', 'java.exe', 'dotnet.exe',
]);

function processMap(rows: ProcessRow[], systemRoot = 'C:\\Windows', entries: ReadonlySet<string> = new Set()) {
  const processes = new Map<number, ProcessRow>();
  const root = systemRoot.toLowerCase().replace(/\\+$/, '') + '\\';
  for (const row of rows) {
    if (!Number.isSafeInteger(row?.id) || row.id <= 0 || !Number.isSafeInteger(row.parent) ||
        typeof row.born !== 'string' || !/^\d{1,20}$/.test(row.born) ||
        typeof row.path !== 'string' || !/^[a-z]:\\[^\r\n]*\.exe$/i.test(row.path)) continue;
    const path = win32.normalize(row.path);
    const name = win32.basename(path).toLowerCase();
    if (path.toLowerCase().startsWith(root) && !shells.has(name)) continue;
    if (skip.has(name) && !entries.has(name)) continue;
    processes.set(row.id, { ...row, path });
  }

  return processes;
}

// Cache ancestry only for the lifetime of this exact process. This also
// handles a helper that outlives a short-lived launcher between snapshots.
export class ProcessTree {
  private known = new Set<string>();

  constructor(private readonly entries: ReadonlySet<string>) {}

  update(rows: ProcessRow[], systemRoot?: string) {
    const processes = processMap(rows, systemRoot, this.entries);
    const next = new Set<string>();
    const key = (row: ProcessRow) => [row.id, row.born, row.path.toLowerCase()].join('|');
    const linked = (child: ProcessRow) => {
      const seen = new Set<number>();
      while (!seen.has(child.id)) {
        seen.add(child.id);
        if (this.known.has(key(child)) || next.has(key(child))) return true;
        const parent = processes.get(child.parent);
        if (!parent || BigInt(parent.born) > BigInt(child.born)) break;
        if (this.entries.has(win32.basename(parent.path).toLowerCase())) return true;
        child = parent;
      }
      return false;
    };
    const descendants: ProcessRow[] = [];
    for (const row of processes.values()) {
      if (this.entries.has(win32.basename(row.path).toLowerCase())) continue;
      if (linked(row)) {
        next.add(key(row));
        if (!sharedRuntimes.has(win32.basename(row.path).toLowerCase())) descendants.push(row);
      }
    }
    this.known = next;
    return descendants;
  }
}

export function relatedApps(rows: ProcessRow[], systemRoot = 'C:\\Windows'): RelatedApp[] {
  const processes = processMap(rows, systemRoot);
  const tree = new ProcessTree(new Set(['chatgpt.exe']));
  const ids = new Set(tree.update(rows, systemRoot).map(row => row.id));
  const candidates = new Map<string, RelatedApp>();
  for (const row of processes.values()) {
    const name = win32.basename(row.path);
    if (name.toLowerCase() === 'chatgpt.exe') continue;
    const descendant = ids.has(row.id);
    const listener = row.listener === true && (descendant || /^codex(?:-[\w-]+)?\.exe$/i.test(name));
    if (!descendant && !listener) continue;
    const key = row.path.toLowerCase();
    const prior = candidates.get(key);
    if (prior) {
      prior.listener ||= listener;
      prior.descendant ||= descendant;
    } else {
      candidates.set(key, { path: row.path, name, listener, descendant });
    }
  }
  return [...candidates.values()].sort((a, b) => Number(b.listener) - Number(a.listener));
}

export async function discoverRelatedApps(): Promise<ActionResult<RelatedApp[]>> {
  const result = await runPowerShell(snapshot, 10000);
  const failed = { ok: false, message: '无法读取 Windows 进程信息，请检查权限后重试。' };
  if (result.code !== 0) return failed;
  try {
    const rows = JSON.parse(result.stdout.trim());
    if (!Array.isArray(rows)) return failed;
    const data = relatedApps(rows, process.env.SystemRoot);
    return { ok: true, data, message: data.length ? '请核对路径，仅添加需要代理的程序。' : '本次未找到可添加的程序。请在 ChatGPT 正在登录或使用相关功能时重新识别。' };
  } catch {
    return failed;
  }
}
