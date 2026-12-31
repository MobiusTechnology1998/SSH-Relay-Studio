import type { LogEntry } from './types';

export interface ParsedHysteriaLog {
  level: LogEntry['level'];
  message: string;
  isConnected?: boolean;
  isErrorLike?: boolean;
  isStreamError?: boolean;
}

/**
 * Strips ANSI terminal color/control sequences (e.g. `\x1b[33mWARN\x1b[0m`)
 * as well as orphaned bracket color tokens if ESC was stripped upstream.
 */
export function stripAnsi(text: string): string {
  return text
    .replace(/\u001b\[[0-9;?]*[ -/]*[@-~]/g, '')
    .replace(/\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g, '');
}

/**
 * Buffers streamed stdout/stderr chunks and emits complete trimmed lines
 * so multi-line chunks are split cleanly and mid-line splits are never torn.
 */
export function createLineSplitter(onLine: (line: string) => void): {
  push: (chunk: string) => void;
  flush: () => void;
} {
  let remainder = '';
  return {
    push(chunk: string) {
      if (!chunk) return;
      const combined = remainder + chunk;
      const parts = combined.split(/\r?\n/);
      remainder = parts.pop() ?? '';
      for (const part of parts) {
        const line = part.trim();
        if (line) onLine(line);
      }
    },
    flush() {
      const line = remainder.trim();
      remainder = '';
      if (line) onLine(line);
    },
  };
}

interface RawHysteriaRecord {
  levelToken: string | null;
  msg: string;
  fields: Record<string, unknown> | null;
}

function parseZapLine(cleaned: string): RawHysteriaRecord {
  // Standard Hysteria 2 (Zap console encoder) format:
  // 2026-12-01T03:01:46+08:00\tINFO\tclient connected\t{"addr": "...", "tx": 25000000}
  const tabParts = cleaned.split('\t').map((p) => p.trim()).filter(Boolean);
  if (tabParts.length >= 3 && /^\d{4}-\d{2}-\d{2}T/.test(tabParts[0])) {
    const levelToken = tabParts[1].toUpperCase();
    const msg = tabParts[2];
    const jsonPart = tabParts.slice(3).join(' ').trim();
    const fields = tryParseJsonObject(jsonPart);
    return { levelToken, msg, fields };
  }

  // Fallback for space-separated format:
  // 2026-12-01T03:01:46+08:00 INFO client connected {"addr": "..."}
  const match = cleaned.match(
    /^\d{4}-\d{2}-\d{2}T\S+\s+(DEBUG|INFO|WARN|WARNING|ERROR|DPANIC|PANIC|FATAL)\s+(.+)$/i
  );
  if (match) {
    const levelToken = match[1].toUpperCase();
    const rest = match[2].trim();
    const jsonIdx = rest.indexOf('{');
    if (jsonIdx > 0) {
      const fields = tryParseJsonObject(rest.slice(jsonIdx).trim());
      if (fields) {
        return { levelToken, msg: rest.slice(0, jsonIdx).trim(), fields };
      }
    }
    return { levelToken, msg: rest, fields: null };
  }

  return { levelToken: null, msg: cleaned, fields: null };
}

function tryParseJsonObject(raw: string): Record<string, unknown> | null {
  if (!raw || !raw.startsWith('{') || !raw.endsWith('}')) return null;
  try {
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function formatTxMbps(txBytesPerSec: unknown): string | null {
  if (typeof txBytesPerSec !== 'number' || !Number.isFinite(txBytesPerSec) || txBytesPerSec <= 0) {
    return null;
  }
  const mbps = (txBytesPerSec * 8) / 1_000_000;
  return mbps >= 10 ? `${Math.round(mbps)} Mbps` : `${mbps.toFixed(1)} Mbps`;
}

function mapLevelToken(token: string | null): LogEntry['level'] {
  switch (token) {
    case 'ERROR':
    case 'DPANIC':
    case 'PANIC':
    case 'FATAL':
      return 'error';
    case 'WARN':
    case 'WARNING':
      return 'warn';
    default:
      return 'info';
  }
}

function isRoutineServerStreamNoise(errMsg: string): boolean {
  const lower = errMsg.toLowerCase();
  // Client/browser canceled stream normally (HTTP/2 cancel, tab close, etc.)
  if (lower.includes('canceled by remote with error code 0')) return true;
  // Cascaded per-stream idle timeouts emitted alongside `client disconnected`
  if (
    (lower.includes('readfrom ') || lower.includes('writeto ')) &&
    lower.includes('timeout: no recent network activity')
  ) {
    return true;
  }
  // Remote upstream closed an idle TCP connection via RST
  if (
    lower.includes('an existing connection was forcibly closed by the remote host') ||
    lower.includes('connection reset by peer')
  ) {
    return true;
  }
  return false;
}

function isLoopbackTarget(reqAddr: string): boolean {
  const lower = reqAddr.toLowerCase();
  return (
    lower.startsWith('127.0.0.1:') ||
    lower.startsWith('[::1]:') ||
    lower.startsWith('localhost:')
  );
}

/**
 * Parses and formats a single Hysteria 2 log line:
 * - Strips ANSI escape sequences and redundant embedded timestamps
 * - Maps Zap severity levels accurately (Hysteria writes all logs to stderr)
 * - Suppresses noisy benign per-stream server errors while highlighting loopback/health failures
 * - Returns `null` when a line should be suppressed
 */
export function parseHysteriaLogLine(
  rawLine: string,
  mode: 'server' | 'client'
): ParsedHysteriaLog | null {
  const cleaned = stripAnsi(rawLine).trim();
  if (!cleaned) return null;

  const { levelToken, msg, fields } = parseZapLine(cleaned);
  const lowerMsg = msg.toLowerCase();
  const baseLevel = mapLevelToken(levelToken);

  if (mode === 'client') {
    if (lowerMsg === 'connected to server') {
      const addr = typeof fields?.addr === 'string' ? fields.addr : '';
      const tx = formatTxMbps(fields?.tx);
      const udp = typeof fields?.udpEnabled === 'boolean' ? (fields.udpEnabled ? 'UDP=开' : 'UDP=关') : null;
      const meta = [udp, tx ? `上行=${tx}` : null].filter(Boolean).join(', ');
      return {
        level: 'success',
        message: `[QUIC] 已连接服务端${addr ? ` ${addr}` : ''}${meta ? ` (${meta})` : ''}`,
        isConnected: true,
        isErrorLike: false,
      };
    }

    if (lowerMsg === 'client mode') {
      return {
        level: 'info',
        message: '[QUIC] 客户端进程已启动',
        isErrorLike: false,
      };
    }

    if (lowerMsg === 'socks5 server listening' || lowerMsg === 'http server listening') {
      const addr = typeof fields?.addr === 'string' ? fields.addr : '';
      const proto = lowerMsg.startsWith('socks5') ? 'SOCKS5' : 'HTTP';
      return {
        level: 'info',
        message: `[QUIC] 本地 ${proto} 监听就绪${addr ? ` (${addr})` : ''}`,
        isErrorLike: false,
      };
    }

    const errField = typeof fields?.error === 'string' ? fields.error : '';
    const isErrorLike =
      baseLevel === 'warn' ||
      baseLevel === 'error' ||
      lowerMsg.includes('error') ||
      lowerMsg.includes('failed') ||
      Boolean(errField);

    // Keep the original SOCKS destination distinct from the IP in a dial error.
    const target = typeof fields?.reqAddr === 'string' && /^[a-z0-9._:[\]%-]+:\d+$/i.test(fields.reqAddr)
      ? ' ' + fields.reqAddr
      : '';
    const detail = errField
      ? `${msg}${target}: ${errField}`
      : fields
        ? `${msg} ${JSON.stringify(fields)}`
        : msg;

    return {
      level: baseLevel === 'info' && isErrorLike ? 'warn' : baseLevel,
      message: `[QUIC] ${detail}`,
      ...(/^(?:socks5 |http )?(?:tcp|udp) error$/.test(lowerMsg) ? { isStreamError: true } : {}),
      isErrorLike,
    };
  }

  // Server mode
  if (lowerMsg === 'server up and running') {
    const listen = typeof fields?.listen === 'string' ? fields.listen : '';
    return {
      level: 'success',
      message: `[QUIC] 服务端已就绪${listen ? ` (${listen})` : ''}`,
      isErrorLike: false,
    };
  }

  if (lowerMsg === 'client connected') {
    const addr = typeof fields?.addr === 'string' ? fields.addr : 'unknown';
    const tx = formatTxMbps(fields?.tx);
    return {
      level: 'info',
      message: `[QUIC] 客户端已连接 ${addr}${tx ? ` (tx=${tx})` : ''}`,
      isErrorLike: false,
    };
  }

  if (lowerMsg === 'client disconnected') {
    const addr = typeof fields?.addr === 'string' ? fields.addr : 'unknown';
    const rawErr = typeof fields?.error === 'string' ? fields.error : '';
    let reason = '';
    if (rawErr.toLowerCase().includes('timeout: no recent network activity')) {
      reason = '空闲超时';
    } else if (rawErr) {
      reason = rawErr;
    }
    return {
      level: 'info',
      message: `[QUIC] 客户端已断开 ${addr}${reason ? ` (${reason})` : ''}`,
      isErrorLike: false,
    };
  }

  if (lowerMsg === 'tcp error' || lowerMsg === 'udp error') {
    const errText = typeof fields?.error === 'string' ? fields.error : '';
    const reqAddr = typeof fields?.reqAddr === 'string' ? fields.reqAddr : '';
    const clientAddr = typeof fields?.addr === 'string' ? fields.addr : '';

    if (errText && isRoutineServerStreamNoise(errText)) {
      return null;
    }

    // Highlight local loopback dial failures (e.g., sshd health probe 127.0.0.1:53622 refused)
    if (reqAddr && isLoopbackTarget(reqAddr)) {
      return {
        level: 'error',
        message: `[QUIC] 本机端口转发失败 ${reqAddr}${clientAddr ? ` (来源 ${clientAddr})` : ''}: ${errText || msg}`,
        isErrorLike: true,
      };
    }

    const proto = lowerMsg.startsWith('udp') ? 'UDP' : 'TCP';
    const targetPart = reqAddr ? ` ${reqAddr}` : '';
    const clientPart = clientAddr ? ` (来源 ${clientAddr})` : '';
    return {
      level: 'warn',
      message: `[QUIC] ${proto} 转发异常${targetPart}${clientPart}: ${errText || msg}`,
      isErrorLike: true,
    };
  }

  const errField = typeof fields?.error === 'string' ? fields.error : '';
  const isErrorLike =
    baseLevel === 'warn' ||
    baseLevel === 'error' ||
    lowerMsg.includes('error') ||
    lowerMsg.includes('failed') ||
    Boolean(errField);

  const detail = errField
    ? `${msg}: ${errField}`
    : fields
      ? `${msg} ${JSON.stringify(fields)}`
      : msg;

  return {
    level: baseLevel === 'info' && isErrorLike ? 'warn' : baseLevel,
    message: `[QUIC] ${detail}`,
    isErrorLike,
  };
}
