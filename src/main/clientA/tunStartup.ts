import type { ChildProcess } from 'child_process';
import os from 'node:os';
import { decodeSshOutputChunk } from '../../shared/commandBuilders';
import { createLineSplitter, stripAnsi } from '../../shared/hysteriaLogParser';
import { PROCESS_TUN_IPV4, isTransientTunConflict } from '../../shared/singBoxConfig';
import { IS_WINDOWS } from '../platform/shell';

export const RETRY_DELAYS_MS = [2000, 5000];

export function tunInterfaceState(name: string) {
  if (!IS_WINDOWS) return 'ready';
  try {
    return os.networkInterfaces()[name]?.some(addr => addr.address === PROCESS_TUN_IPV4)
      ? 'ready' : 'missing';
  } catch {
    return 'unknown';
  }
}

export function waitForRetry(delay: number, signal: AbortSignal) {
  return new Promise<void>(resolve => {
    const finish = () => {
      clearTimeout(timer);
      signal.removeEventListener('abort', finish);
      resolve();
    };
    const timer = setTimeout(finish, delay);
    signal.addEventListener('abort', finish, { once: true });
    if (signal.aborted) finish();
  });
}

type StartOutcome = { ok: true } | { ok: false; detail: string; retry?: boolean };
const started = /^(?:(?:[+-]\d{4}\s+)?(?:\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:\.\d+)?\s+)?INFO(?:\[\d+\])?\s+)?sing-box started(?: \([^)]+\))?$/i;

// Keep draining both streams after startup. Wait for close (not exit) before
// classifying a failed launch so the last, possibly unterminated FATAL is read.
export function monitorTun(child: ChildProcess, name: string, signal: AbortSignal,
  onLine: (line: string) => void, onWaiting: () => void,
  onStopped: (code: number | null, output: string) => void): Promise<StartOutcome> {
  return new Promise(resolve => {
    let recent = '';
    let announced = false;
    let settled = false;
    let polling: NodeJS.Timeout | undefined;
    const finish = (result: StartOutcome) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      clearInterval(polling);
      signal.removeEventListener('abort', cancel);
      resolve(result);
    };
    const cancel = () => finish({ ok: false, detail: '启动已取消' });
    const deadline = setTimeout(() => {
      const reason = announced ? '未确认虚拟网卡 ' + name + ' 的地址 ' + PROCESS_TUN_IPV4 : '未收到 sing-box 启动成功日志';
      finish({ ok: false, detail: '启动超时（30 秒） · ' + reason });
    }, 30_000);
    signal.addEventListener('abort', cancel, { once: true });
    if (signal.aborted) cancel();

    const check = () => {
      if (child.exitCode == null && child.signalCode == null && tunInterfaceState(name) === 'ready') {
        finish({ ok: true });
      }
    };
    const handle = (raw: string) => {
      if (signal.aborted) return;
      const line = stripAnsi(raw).trim();
      if (!line) return;
      recent = (recent + '\n' + line).slice(-4000);
      onLine(line);
      if (!settled && !announced && started.test(line)) {
        announced = true;
        check();
        if (!settled) {
          polling = setInterval(check, 200);
          onWaiting();
        }
      }
    };
    const stdout = createLineSplitter(handle);
    const stderr = createLineSplitter(handle);
    child.stdout?.on('data', (chunk: Buffer) => stdout.push(decodeSshOutputChunk(chunk)));
    child.stderr?.on('data', (chunk: Buffer) => stderr.push(decodeSshOutputChunk(chunk)));
    child.once('error', err => finish({ ok: false, detail: err.message }));
    child.once('close', (code, reason) => {
      stdout.flush();
      stderr.flush();
      if (signal.aborted) return;
      if (settled) return onStopped(code, recent);
      const detail = recent.trim() || 'sing-box 退出 (code=' + code + ', signal=' + reason + ')';
      finish({ ok: false, detail, retry: code === 1 && isTransientTunConflict(detail) });
    });
  });
}
