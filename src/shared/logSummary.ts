import type { LogEntry } from './types';

const WINDOW_MS = 60_000;

// Group repeated transport symptoms only. Keep health checks, other DNS
// failures and process-level errors separate.
function warningLabel(entry: LogEntry): string | undefined {
  if (entry.level !== 'warn') return;
  const { source, message } = entry;
  if (source === 'tunnel') {
    const dial = message.match(/^\[QUIC\] SOCKS5 TCP error (\S+:\d+): dial error: dial tcp[46]? (\S+:\d+): i\/o timeout$/);
    if (dial) {
      const target = dial[1] === dial[2] ? dial[1] : dial[1] + ' → ' + dial[2];
      return '[QUIC] 中转端连接目标超时 · ' + target;
    }
  }
  if (source === 'clientA' && message.startsWith('[sing-box] ')) {
    if (/connection: (?:open connection to \S+|listen packet connection) using outbound\/socks\[[^\]]+\]: EOF$/.test(message)) {
      return '[sing-box] SOCKS 代理连接提前关闭 · EOF';
    }
    if (/dns: exchange failed for .+ dial TCP connection: EOF$/.test(message)) {
      return '[sing-box] DNS 查询连接提前关闭 · EOF';
    }
    const direct = message.match(/connection: open connection to (\S+:\d+) using outbound\/direct\[direct\]: dial tcp[46]? (\S+:\d+): i\/o timeout( · 进程 .+)?$/);
    if (direct) {
      const target = direct[1] === direct[2] ? direct[1] : direct[1] + ' → ' + direct[2];
      return '[sing-box] 本机直连超时 · ' + target + (direct[3] ?? '');
    }
  }
}

export function summarizeLogs(logs: readonly LogEntry[]) {
  const rows = new Map<string, LogEntry>();
  const groups = new Map<string, { first: number; count: number; lastId: string }>();
  let warnings = 0;
  let errors = 0;
  for (const entry of logs) {
    const label = warningLabel(entry);
    if (label) {
      let group = groups.get(label);
      if (!group || entry.timestamp - group.first >= WINDOW_MS || entry.timestamp < group.first) {
        group = { first: entry.timestamp, count: 0, lastId: entry.id };
        groups.set(label, group);
        warnings++;
      } else {
        // Keep chronological order by showing the most recent occurrence.
        rows.delete(group.lastId);
      }
      group.lastId = entry.id;
      group.count++;
      const count = group.count > 1 ? '（共 ' + group.count + ' 次）' : '';
      rows.set(entry.id, { ...entry, message: label + count });
    } else {
      if (entry.level === 'warn') warnings++;
      if (entry.level === 'error') errors++;
      rows.set(entry.id, entry);
    }
  }
  return { rows: [...rows.values()], warnings, errors };
}
