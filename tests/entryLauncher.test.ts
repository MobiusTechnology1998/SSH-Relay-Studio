import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import { spawn } from 'child_process';
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest';
import { isLocalPortListening, runPowerShell } from '../src/main/platform/shell';
import { launchEntry, liveTarget } from '../src/main/clientA/entryLauncher';
import { PROXY_TARGETS } from '../src/shared/proxyTargets';
import type { AppSettings, TunnelStatus } from '../src/shared/types';

vi.mock('../src/main/platform/shell', () => ({
  IS_WINDOWS:true, runPowerShell:vi.fn(), isLocalPortListening:vi.fn()
}));
vi.mock('child_process', () => ({spawn:vi.fn()}));

const paths = Object.fromEntries(PROXY_TARGETS.map(t => [t.id, 'D:\\客户端 文件\\' + t.exe]));
const settings = {processTun:{entryPaths:paths}} as AppSettings;
const status = {state:'connected', nodeId:'A', mode:'socks5', localPort:2089, activeEngine:'hysteria2', connectedSince:1} as TunnelStatus;
const launch = (id:string) => launchEntry(id,settings,()=>status,()=>false);
const result = (stdout:string) => ({code:0,stdout,stderr:''});

beforeEach(() => {
  vi.spyOn(fs,'existsSync').mockReturnValue(true);
  vi.mocked(isLocalPortListening).mockResolvedValue(true);
  vi.mocked(spawn).mockImplementation(() => {
    const child = Object.assign(new EventEmitter(),{unref:vi.fn()});
    queueMicrotask(()=>{ child.emit('spawn'); child.emit('close',0); });
    return child as unknown as ReturnType<typeof spawn>;
  });
});
afterEach(()=>{vi.restoreAllMocks();vi.resetAllMocks();});

describe('single application entry',()=>{
  it.each(PROXY_TARGETS)('verifies $name before and after launching on the active port',async target=>{
    vi.mocked(runPowerShell).mockResolvedValueOnce(result('absent')).mockResolvedValueOnce(result('matched'));
    expect((await launch(target.id)).ok).toBe(true);
    const [exe,args,opts] = vi.mocked(spawn).mock.calls[0] as unknown as [string,string[],{env:NodeJS.ProcessEnv}];
    expect(exe).toBe(paths[target.id]);
    expect(args).toContain('--proxy-server=http://127.0.0.1:2089');
    expect(args).toContain('--disable-quic');
    expect(args.some(a=>a.startsWith('--user-data-dir=') && a.endsWith('builtin-'+target.id))).toBe(target.id!=='chatgpt');
    expect(opts.env).toMatchObject({HTTP_PROXY:'http://127.0.0.1:2089',NO_PROXY:'localhost,127.0.0.1,::1'});
    if (target.id==='antigravity') expect(opts.env.grpc_proxy).toBe(opts.env.HTTP_PROXY);
    expect(runPowerShell).toHaveBeenCalledTimes(2);
    expect(vi.mocked(runPowerShell).mock.calls[0][0]).not.toContain(paths[target.id]);
  });

  it('refuses unverified and conflicting instances or a changed node',async()=>{
    for (const state of ['unknown','conflict','matched']) {
      vi.mocked(runPowerShell).mockResolvedValueOnce(result(state));
      expect((await launch('chatgpt')).ok).toBe(false);
    }
    vi.mocked(runPowerShell).mockResolvedValueOnce(result('absent'));
    let calls = 0;
    expect((await launchEntry('chrome',settings,()=> ++calls < 3 ? status : {...status,nodeId:'B'},()=>false)).ok).toBe(false);
    expect(spawn).not.toHaveBeenCalled();
  });

  it('does not infer success after spawn when another instance took over',async()=>{
    vi.mocked(runPowerShell).mockResolvedValueOnce(result('absent')).mockResolvedValueOnce(result('conflict'));
    const first = launch('edge');
    expect((await launch('edge')).ok).toBe(false);
    expect((await first).ok).toBe(false);
    expect(spawn).toHaveBeenCalledTimes(1);
  });

  it('checks active tunnel and mode and rejects arbitrary executable IDs',async()=>{
    expect(liveTarget({...status,state:'disconnected'})).toBeUndefined();
    expect(liveTarget({...status,fallbackActive:true})?.engine).toBe('openssh');
    expect((await launch('other.exe')).ok).toBe(false);
    expect((await launchEntry('chrome',settings,()=>status,()=>true)).ok).toBe(false);
    vi.mocked(isLocalPortListening).mockResolvedValueOnce(false);
    expect((await launch('edge')).ok).toBe(false);
    expect(spawn).not.toHaveBeenCalled();
  });

  it('starts PowerShell with scoped environment only',async()=>{
    expect((await launch('powershell')).ok).toBe(true);
    expect(spawn).toHaveBeenCalledWith(expect.stringMatching(/powershell.exe$/),expect.arrayContaining([expect.stringContaining('Start-Process')]),
      expect.objectContaining({env:expect.objectContaining({HTTPS_PROXY:'http://127.0.0.1:2089'})}));
  });
});
