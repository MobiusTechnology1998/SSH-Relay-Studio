import { win32 } from 'node:path';
import { chatGptStorePattern } from '../../shared/singBoxConfig';
import type { ActionResult } from '../../shared/types';
import { runPowerShell } from '../platform/shell';

// Codex login/src/server.rs uses 1455 by default and 1457 as a fallback.
// Query listeners only. Never connect to the callback or inspect arguments.
const query = [
  "$ErrorActionPreference = 'Stop'",
  '$rows = @(Get-NetTCPConnection -State Listen |',
  "  Where-Object { $_.LocalAddress -in @('127.0.0.1','::1') -and $_.LocalPort -in @(1455,1457) } |",
  '  ForEach-Object {',
  '    $owner = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue',
  '    [pscustomobject]@{ port = $_.LocalPort; path = $owner.Path }',
  '  })',
  'ConvertTo-Json -InputObject $rows -Compress',
].join('\n');

export class LoginProbe {
  private owners = new Map<string, { name: string }>();
  private timer?: ReturnType<typeof setTimeout>;
  private generation = 0;

  clear() {
    this.generation++;
    clearTimeout(this.timer);
    this.owners.clear();
  }

  identify(path: string) {
    return this.owners.size ? this.owners.get(path.toLowerCase()) : undefined;
  }

  isCurrent(owner: { name: string }) {
    return [...this.owners.values()].includes(owner);
  }

  async inspect(): Promise<ActionResult> {
    this.clear();
    const generation = this.generation;
    const failed = { ok: false, message: '无法读取本机监听端口，请检查 Windows 网络管理权限。' };
    const result = await runPowerShell(query, 8000);
    if (generation !== this.generation) return { ok: false, message: '本次检查已取消。' };
    if (result.code !== 0) return failed;
    let rows;
    try {
      rows = JSON.parse(result.stdout.trim());
    } catch {
      return failed;
    }
    if (!Array.isArray(rows)) return failed;
    if (!rows.length) {
      return { ok: false, message: '未发现本机 1455 或 1457 监听。请在浏览器等待授权时检查。其他端口或登录方式无法通过此项判断。' };
    }

    const summary = new Set<string>();
    for (const row of rows) {
      if (row?.port !== 1455 && row?.port !== 1457) continue;
      const path = typeof row.path === 'string' ? row.path : '';
      const name = win32.basename(path);
      const store = chatGptStorePattern.test(path);
      if (!win32.isAbsolute(path) || !/^[\w.-]+\.exe$/i.test(name) ||
          (!store && !/^(ChatGPT|codex(?:-[a-z0-9_-]+)?)\.exe$/i.test(name))) {
        summary.add(row.port + ' 的监听程序未识别');
        continue;
      }
      this.owners.set(path.toLowerCase(), { name });
      summary.add(row.port + ' 由 ' + name + ' 监听' + (store ? '（ChatGPT 商店目录）' : ''));
    }
    if (!this.owners.size) return { ok: false, message: [...summary].join('，') || failed.message };
    this.timer = setTimeout(() => this.clear(), 120000);
    return {
      ok: true,
      message: [...summary].join('，') + '。请继续登录。接下来 2 分钟内，同一路径程序的新 443 连接会在完整日志标注 [登录诊断]。其他实例也可能使用同一路径。',
    };
  }
}
