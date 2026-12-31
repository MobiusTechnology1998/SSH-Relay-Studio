import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'child_process';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { ProcessTunManager } from '../src/main/clientA/processTunManager';
import { getDefaultProcessTunPrefs } from '../src/shared/singBoxConfig';
import { execCmd } from '../src/main/platform/shell';

const { directory } = vi.hoisted(() => ({ directory: { path: '' } }));
vi.mock('electron', () => ({app: { getPath: () => directory.path }}));
vi.mock('child_process', () => ({spawn:vi.fn()}));
vi.mock('../src/main/platform/binaryMgr', () => ({inspectSingBoxBinary:async()=>({ installed:true, path:'sing-box' })}));
vi.mock('../src/main/platform/shell', () => ({IS_WINDOWS:false,execCmd:vi.fn(),isLocalPortListening:async()=>true}));
vi.mock('../src/main/logger', () => ({logger:{info:vi.fn(),warn:vi.fn(),error:vi.fn(),success:vi.fn()}}));

const node = {host:'203.0.113.1', mode:'socks5', engine:'hysteria2', localPort:1080} as const;
const selected = getDefaultProcessTunPrefs();
const system = {...selected,scope:'system' as const};
const verified = {code:0,stdout:'',stderr:''};
const kill = vi.fn();

beforeEach(()=>{
  directory.path = fs.mkdtempSync(path.join(os.tmpdir(),'relay-config-'));
  vi.mocked(execCmd).mockResolvedValue(verified);
  vi.mocked(spawn).mockImplementation(()=>{
    const child = Object.assign(new EventEmitter(),{pid:123,exitCode:null,kill,stdout:new EventEmitter()});
    setImmediate(()=>child.stdout.emit('data',Buffer.from('sing-box started\n')));
    return child as unknown as ReturnType<typeof spawn>;
  });
});
afterEach(()=>{
  fs.rmSync(directory.path,{recursive:true,force:true});
  vi.resetAllMocks();
});

it('retains the running scope and file if a new configuration fails preflight', async()=>{
  const manager = new ProcessTunManager();
  expect((await manager.start(node,system)).ok).toBe(true);
  const status = manager.getStatus();
  const original = fs.readFileSync(status.configPath!,'utf8');
  vi.mocked(execCmd).mockResolvedValueOnce({code:1,stderr:'invalid regex',stdout:''});
  expect((await manager.start(node,selected)).ok).toBe(false);
  expect(manager.getStatus()).toEqual(status);
  expect(manager.getAppliedPrefs()).toEqual(system);
  expect(fs.readFileSync(status.configPath!,'utf8')).toEqual(original);
  expect(kill).not.toHaveBeenCalled();
  expect((await manager.start(node,selected)).ok).toBe(true);
  expect(manager.getStatus().scope).toBe('selected');
  expect(kill).toHaveBeenCalledTimes(1);
  await manager.stop();
  expect(manager.getStatus().scope).toBeUndefined();
});

it('cancels queued validation on disconnect without creating a new TUN',async()=>{
  const manager = new ProcessTunManager();
  let finish!: () => void;
  vi.mocked(execCmd).mockImplementationOnce(()=>new Promise(resolve=>{finish=()=>resolve(verified);}));
  const result = manager.start(node,system);
  await vi.waitFor(()=>expect(finish).toBeDefined());
  await manager.stop();
  finish();
  expect((await result).ok).toBe(false);
  expect(manager.getStatus().state).toBe('stopped');
  expect(spawn).not.toHaveBeenCalled();
  expect(fs.readdirSync(directory.path)).toEqual([]);
});
