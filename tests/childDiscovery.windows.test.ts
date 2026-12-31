import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { expect, it, vi } from 'vitest';
import { ChildDiscovery, writeChildRules } from '../src/main/clientA/childDiscovery';

// Exercise real Windows CIM and PowerShell during the Windows release build.
// No TUN, administrator permissions, external sites or user login are needed.
it.runIf(process.platform === 'win32')('observes a new Windows child, then retires its path on exit', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'relay-watch-'));
  const file = path.join(dir, 'children.json');
  const name = 'relay-test-' + process.pid + '.exe';
  const exe = path.join(dir, name);
  const watcher = new ChildDiscovery(file, [path.basename(process.execPath).toLowerCase()], status => {
    ready = status.state === 'watching' || status.state === 'polling';
  });
  let ready = false;
  let child: ReturnType<typeof spawn> | undefined;
  const matches = () => {
    const rules = JSON.parse(fs.readFileSync(file, 'utf8')).rules;
    return rules.some((rule: { process_path_regex: string[] }) =>
      rule.process_path_regex.some(s => new RegExp(s.slice(4), 'i').test(exe)));
  };
  const wait = { timeout: 20000, interval: 250 };
  try {
    fs.copyFileSync(process.execPath, exe);
    writeChildRules(file, []);
    watcher.start();
    await vi.waitFor(() => expect(ready).toBe(true), wait);
    expect(matches()).toBe(false);
    child = spawn(exe, ['-e', 'setTimeout(() => {}, 60000)'], { windowsHide: true, stdio: 'ignore' });
    await once(child, 'spawn');
    await vi.waitFor(() => expect(matches()).toBe(true), wait);
    const exited = once(child, 'exit');
    child.kill();
    await exited;
    await vi.waitFor(() => expect(matches()).toBe(false), wait);
  } finally {
    watcher.stop();
    if (child && child.exitCode === null && !child.killed) child.kill();
    fs.rmSync(dir, { force: true, recursive: true, maxRetries: 6, retryDelay: 150 });
  }
}, 75000);
