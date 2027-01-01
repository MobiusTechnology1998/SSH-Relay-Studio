import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'child_process';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { ProcessTunManager } from '../src/main/clientA/processTunManager';
import { DEFAULT_PROCESS_TUN_INTERFACE, getDefaultProcessTunPrefs } from '../src/shared/singBoxConfig';
import { logger } from '../src/main/logger';

const directory = vi.hoisted(() => ({ path: '' }));
vi.mock('electron', () => ({ app: { getPath: () => directory.path } }));
vi.mock('child_process', () => ({ spawn: vi.fn() }));
vi.mock('../src/main/platform/binaryMgr', () => ({ inspectSingBoxBinary: async () => ({ installed: true, path: 'sing-box' }) }));
vi.mock('../src/main/platform/privilege', () => ({ checkIsAdmin: async () => true }));
vi.mock('../src/main/platform/shell', () => ({
  IS_WINDOWS: true, isLocalPortListening: async () => true,
  execCmd: async () => ({ code: 0, stdout: '', stderr: '' }),
}));
vi.mock('../src/main/clientA/relayRoute', () => ({ checkRelayRoute: async () => ({ message: 'ok' }) }));
vi.mock('../src/main/clientA/childDiscovery', () => ({
  ChildDiscovery: class { start() {} stop() {} }, writeChildRules: vi.fn(),
}));
vi.mock('../src/main/logger', () => ({
  logger: { add: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn(), success: vi.fn() },
}));

const node = { host: '203.0.113.1', mode: 'socks5', engine: 'hysteria2', localPort: 1080 } as const;
const prefs = getDefaultProcessTunPrefs();
const conflict = 'FATAL[0015] start service: start inbound: start inbound/tun[tun-in]: configure tun interface: ' +
  '(create adapter: Cannot create a file when that file already exists. | open existing adapter: Element not found.)';
const success = '+0800 2027-01-01 06:42:35 INFO sing-box started (0.37s)\n';
const connection = () => ({ target: node, fallbackActive: false });
const tick = (ms = 0) => vi.advanceTimersByTimeAsync(ms);

class Core extends EventEmitter {
  stdout = new EventEmitter();
  stderr = new EventEmitter();
  exitCode: number | null = null;
  constructor(public pid: number) { super(); }
  log(text: string) { this.stderr.emit('data', Buffer.from(text)); }
  close(text: string) {
    this.exitCode = 1;
    this.emit('exit', 1, null);
    this.log(text); // trailing, unterminated stderr can arrive after exit
    this.emit('close', 1, null);
  }
}
let manager: ProcessTunManager;
let cores: Core[];
let address: string;
beforeEach(() => {
  vi.useFakeTimers();
  directory.path = fs.mkdtempSync(path.join(os.tmpdir(), 'relay-tun-'));
  manager = new ProcessTunManager();
  cores = [];
  address = '172.19.0.1';
  vi.spyOn(os, 'networkInterfaces').mockImplementation(() => ({
    [DEFAULT_PROCESS_TUN_INTERFACE]: [{ address } as os.NetworkInterfaceInfo],
    other: [{ address: '172.19.0.1' } as os.NetworkInterfaceInfo],
  }));
  vi.mocked(spawn).mockImplementation(() => {
    const core = new Core(100 + cores.length);
    cores.push(core);
    return core as unknown as ReturnType<typeof spawn>;
  });
});
afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.clearAllMocks();
  fs.rmSync(directory.path, { recursive: true, force: true });
});

it('does not declare success at 1.8s, recovers from the 15s Wintun failure and waits for the right address', async () => {
  const result = manager.start(node, prefs);
  await tick(1800);
  expect(manager.getStatus().state).toBe('starting');
  cores[0].log('WARN start inbound/tun[tun-in] take too much time to finish!\n');
  await tick(13_450);
  expect(manager.getStatus().state).toBe('starting');
  cores[0].close(conflict);
  await tick(1999);
  expect(cores).toHaveLength(1);
  expect(manager.getStatus().startupDetail).toContain('1/2');
  await tick(1);
  address = '172.19.0.2';
  cores[1].log(success);
  await tick(500);
  expect(manager.getStatus().startupDetail).toContain('等待虚拟网卡');
  expect(logger.success).not.toHaveBeenCalled();
  address = '172.19.0.1';
  await tick(200);
  expect((await result).ok).toBe(true);
  expect(manager.getStatus()).toMatchObject({ state: 'running', pid: 101 });
  expect(logger.error).not.toHaveBeenCalled();
  expect(logger.success).toHaveBeenCalledTimes(1);
});

it('limits retries to two, giving each attempt its own deadline', async () => {
  const result = manager.start(node, prefs);
  for (const delay of [2000, 5000]) {
    await tick(15_000);
    const count = cores.length;
    cores[count - 1].close(conflict);
    await tick(delay - 1);
    expect(cores).toHaveLength(count);
    await tick(1);
    expect(cores).toHaveLength(count + 1);
  }
  cores[2].close(conflict);
  await tick(60_000);
  expect((await result).message).toContain('同名 Wintun');
  expect(manager.getStatus()).toMatchObject({ state: 'error', pid: null });
  expect(cores).toHaveLength(3);
});

it.each(['FATAL create adapter: Access is denied.', 'FATAL interface already exists', 'FATAL decode config'])(
  'does not retry unrelated errors: %s', async line => {
    const result = manager.start(node, prefs);
    await tick();
    cores[0].close(line);
    await tick(60_000);
    expect((await result).ok).toBe(false);
    expect(cores).toHaveLength(1);
  });

it.each([true, false])('times out without both signals (announced=%s)', async announced => {
  const result = manager.start(node, prefs);
  await tick();
  if (announced) address = '';
  cores[0].log(announced ? success : 'WARN expected sing-box started\n');
  await tick(29_999);
  expect(manager.getStatus().state).toBe('starting');
  await tick(251);
  expect((await result).message).toContain(announced ? '172.19.0.1' : '启动成功日志');
  expect(cores).toHaveLength(1);
});

it.each([true, false])('stop cancels startup and queued retries (backoff=%s)', async backoff => {
  const result = manager.start(node, prefs);
  await tick();
  if (backoff) cores[0].close(conflict);
  await tick();
  const stopped = manager.stop();
  await tick(250);
  await stopped;
  expect(await result).toMatchObject({ ok: false, cancelled: true });
  cores[0].log(success);
  await tick(60_000);
  expect(manager.getStatus().state).toBe('stopped');
  expect(cores).toHaveLength(1);
});

async function start() {
  const result = manager.start(node, prefs);
  await tick();
  cores[0].log('\x1b[32mINFO\x1b[0m[0000] sing-box started (0.4s)\n');
  expect((await result).ok).toBe(true);
}

it('does not retry runtime crashes', async () => {
  await start();
  cores[0].close(conflict);
  await tick(60_000);
  expect(manager.getStatus().lastError).toContain('意外退出');
  expect(cores).toHaveLength(1);
});

it('restores a missing adapter on wake with the applied scope, ignoring the old core', async () => {
  await start();
  manager.handleSystemResume(connection);
  address = '';
  await tick(4999);
  expect(cores).toHaveLength(1);
  await tick(251);
  expect(cores).toHaveLength(2);
  cores[0].close(conflict);
  address = '172.19.0.1';
  cores[1].log(success);
  await tick();
  expect(manager.getAppliedPrefs()).toEqual(prefs);
  expect(manager.getStatus()).toMatchObject({ state: 'running', pid: 101 });
});

it('leaves healthy, unverified, disconnected or manually stopped sessions alone on wake', async () => {
  await start();
  manager.handleSystemResume(connection);
  await tick(5000);
  vi.mocked(os.networkInterfaces).mockImplementationOnce(() => { throw new Error('unavailable'); });
  manager.handleSystemResume(connection);
  await tick(5000);
  address = '';
  manager.handleSystemResume(() => ({ fallbackActive: false }));
  await tick(5000);
  manager.handleSystemResume(connection);
  const stopped = manager.stop();
  await tick(5000);
  await stopped;
  expect(cores).toHaveLength(1);
});
