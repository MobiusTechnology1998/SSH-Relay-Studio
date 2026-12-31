import { describe, expect, it } from 'vitest';
import { createTunIssueParser } from '../src/main/clientA/tunIssues';
import { parseHysteriaLogLine } from '../src/shared/hysteriaLogParser';
import { summarizeLogs } from '../src/shared/logSummary';
import type { LogEntry } from '../src/shared/types';

const target = '192.0.2.12:443';
const dial = '[QUIC] SOCKS5 TCP error ' + target + ': dial error: dial tcp4 ' + target + ': i/o timeout';
const direct = '+0800 2026-01-01 12:34:56 ERROR [42 5.0s] connection: open connection to ' +
  target + ' using outbound/direct[direct]: dial tcp ' + target + ': i/o timeout';
const warning = (timestamp: number, message = dial): LogEntry => ({
  id: String(timestamp), timestamp, level: 'warn', source: message.startsWith('[sing-box]') ? 'clientA' : 'tunnel', message,
});

describe('destination timeout diagnostics', () => {
  it('identifies stream failures separately from tunnel failures', () => {
    const line = '2026-01-01T00:00:00Z\tWARN\tSOCKS5 TCP error\t' +
      JSON.stringify({ reqAddr: target, error: 'dial error: dial tcp4 ' + target + ': i/o timeout' });
    expect(parseHysteriaLogLine(line, 'client')).toMatchObject({
      isStreamError: true, level: 'warn', message: dial,
    });
    const fatal = parseHysteriaLogLine('2026-01-01T00:00:00Z\tFATAL\tfailed to connect', 'client');
    expect(fatal?.isStreamError).toBeFalsy();
    expect(fatal?.level).toBe('error');
  });

  it('matches severity tokens and associates direct dials with a recent basename only', () => {
    const parse = createTunIssueParser();
    expect(parse('INFO [3 0ms] outbound connection to fatal.error.example:443')).toBeUndefined();
    expect(parse('FATAL[0000] cannot start')?.level).toBe('error');
    expect(parse('WARN[0001] degraded')?.level).toBe('warn');
    parse('INFO [42 0ms] router: found process path: C:\\Private\\demo.exe, user: Alice', 0);
    expect(parse(direct, 5000)).toEqual({ level: 'warn', message: '[sing-box] ' + direct + ' · 进程 demo.exe' });
    expect(parse(direct.replace('[42 ', '[24 '), 5000)?.message).not.toContain('demo.exe');
    expect(parse(direct, 15000)?.message).not.toContain('demo.exe');
  });

  it('counts grouped warnings separately, retaining raw events and chronological order', () => {
    const a = warning(0);
    const b = warning(5, '[sing-box] ' + direct);
    const logs = [a, b, warning(100), warning(101, b.message.replace('[42 ', '[43 ')),
      warning(59999), warning(60000)];
    const { rows, warnings, errors } = summarizeLogs(logs);
    expect({ warnings, errors }).toEqual({ warnings: 3, errors: 0 });
    expect(rows.map(row => row.timestamp)).toEqual([101, 59999, 60000]);
    expect(rows[0].message).toContain('本机直连超时 · ' + target + '（共 2 次）');
    expect(rows[1].message).toContain('中转端连接目标超时 · ' + target + '（共 3 次）');
    expect(logs.map(row => row.message)).toContain(dial);
    expect(logs[3].message).toContain('[43 ');
  });

  it('keeps distinct targets, owners, health failures and error-level events visible', () => {
    const owner = '[sing-box] ' + direct + ' · 进程 ';
    const probe = '[QUIC] 端到端探活失败 (1/2): timeout';
    const logs = [warning(0), warning(1, dial.replace(target, 'example.test:443')),
      warning(2, owner + 'one.exe'), warning(3, owner + 'two.exe'),
      warning(4, probe), warning(5, probe), { ...warning(6), level: 'error' as const }];
    const summary = summarizeLogs(logs);
    expect(summary.rows).toHaveLength(7);
    expect(summary.rows[1].message).toContain('example.test:443 → ' + target);
    expect(summary.warnings).toBe(6);
    expect(summary.errors).toBe(1);
  });
});
