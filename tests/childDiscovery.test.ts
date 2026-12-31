import { afterEach, describe, it, expect, vi } from 'vitest';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { spawn } from 'node:child_process';
import {
  buildSingBoxTunConfig, BUILTIN_PROCESS_TUN_PRESETS, createRuleFromPreset,
  discoveryEntries, getDefaultProcessTunPrefs, tunFingerprint,
} from '../src/shared/singBoxConfig';
import { ProcessTree } from '../src/main/clientA/relatedApps';
import { ChildDiscovery, writeChildRules } from '../src/main/clientA/childDiscovery';
import { createAppRouteTrace } from '../src/main/clientA/appRouteTrace';

vi.mock('node:child_process', async importOriginal => ({
  ...await importOriginal<typeof import('node:child_process')>(), spawn: vi.fn(),
}));
const preset = (id: string) => createRuleFromPreset(BUILTIN_PROCESS_TUN_PRESETS.find(p => p.id === id)!);
const row = (id: number, parent: number, name: string, born = id) =>
  ({id, parent, path: 'D:\\Apps\\' + name, born: String(born)});
const root = row(1, 0, 'ChatGPT.exe');
const child = row(2, 1, 'tools (x64)\\codex.exe');
const grandchild = row(3, 2, '新版\\helper+.exe');
const other = row(4, 0, 'Editor\\codex.exe');
const tree = () => new ProcessTree(new Set(['chatgpt.exe']));

describe('entry-based child discovery', () => {
  it('upgrades existing rules without turning helper rules or infrastructure into roots', () => {
    const legacy = { ...preset('chatgpt'), processNames: ['CHATGPT.exe', 'other.exe'] };
    const protectedRule = { ...preset('edge'), processNames: ['SSH.exe','sing-box.exe'], followChildren: true };
    expect(discoveryEntries([legacy, preset('edge'), protectedRule])).toEqual(['chatgpt.exe','msedge.exe']);
    legacy.followChildren = false;
    expect(discoveryEntries([legacy])).toEqual([]);
    legacy.followChildren = true;
    expect(discoveryEntries([legacy])).toEqual(['chatgpt.exe', 'other.exe']);
    legacy.enabled = false;
    expect(discoveryEntries([legacy])).toEqual([]);
  });

  it('finds already running and new descendants, follows an orphan until exit, and rejects a recycled PID', () => {
    const t = tree();
    expect(t.update([other, root, child])).toEqual([child]);
    expect(t.update([grandchild, root, child, other])).toEqual([grandchild, child]);
    expect(t.update([grandchild, other])).toEqual([grandchild]);
    expect(t.update([{...grandchild, born:'77777'}, other])).toEqual([]);
    expect(t.update([other, { ...child, listener: true }])).toEqual([]);
    expect(t.update([root, row(5,1,'upgrade\\codex.exe')])[0].path).toContain('upgrade');
  });

  it('can follow a launcher without routing other users of its runtime', () => {
    expect(tree().update([root, row(2,1,'node.exe'), grandchild])).toEqual([grandchild]);
  });

  it('does not descend through shared browsers or relay processes', () => {
    expect(tree().update([root, row(2,1,'msedge.exe'), grandchild, row(4,1,'hysteria.exe'),
      row(5,4,'helper.exe'), row(6,1,'msedgewebview2.exe')])).toEqual([]);
  });

  it('keeps DNS, UDP fallback and TLS forwarding scoped to the live rule set', () => {
    const prefs = { ...getDefaultProcessTunPrefs(), rules: [preset('chatgpt')] };
    const node = { mode:'socks5', engine:'hysteria2', localPort:1080 } as const;
    const childrenFile = 'C:\\User\\children.json';
    const cfg = JSON.parse(buildSingBoxTunConfig(node, prefs, { childrenFile, fallbackActive:true }).configJson);
    expect(cfg.route.rule_set).toEqual([{type:'local', tag:'entry-children', format:'source', path:childrenFile}]);
    expect(cfg.route.final).toBe('direct');
    expect(cfg.dns.rules).toContainEqual({rule_set:['entry-children'],action:'route',server:'dns-remote'});
    expect(cfg.dns.rules).toContainEqual(expect.objectContaining({rule_set:['entry-children'],query_type:['AAAA']}));
    expect(cfg.route.rules).toContainEqual({rule_set:['entry-children'],network:'udp',port:443,action:'reject'});
    const match = cfg.route.rules.find((r: Record<string, unknown>) => r.outbound === 'child-relay' && r.override_address === 'auth.openai.com');
    expect(match.rules[0].rules).toEqual([{rule_set:['entry-children']}]);
    const before = tunFingerprint(prefs);
    prefs.rules[0].followChildren = false;
    expect(tunFingerprint(prefs)).not.toBe(before);
    expect(buildSingBoxTunConfig(node, prefs, {childrenFile}).configJson).not.toMatch(/child-relay|entry-children/);
    prefs.rules = [{ ...preset('cursor'), followChildren: true }];
    const otherConfig = buildSingBoxTunConfig(node, prefs, {childrenFile}).configJson;
    expect(otherConfig).toContain('child-relay');
    expect(otherConfig).not.toContain('auth.openai.com');
  });

  it('labels auto-routed Codex without logging unrelated direct connections', () => {
    const trace = createAppRouteTrace();
    trace('INFO [7 0ms] router: found process path: C:\\App\\codex.exe');
    expect(trace('INFO [7 1ms] outbound/socks[child-relay]: outbound connection to auth.openai.com:443')?.app).toBe('Codex');
    expect(trace('INFO [8 1ms] outbound/socks[child-relay]: outbound connection to api.openai.com:443')?.app).toBe('子进程');
    trace('INFO [9 0ms] router: found process path: C:\\Other\\codex.exe');
    expect(trace('INFO [9 1ms] outbound/direct[direct]: outbound connection to 203.0.113.2:443')).toBeUndefined();
  });
});

describe('live rule file and worker lifecycle', () => {
  let dir: string;
  afterEach(() => {
    vi.useRealTimers();
    vi.resetAllMocks();
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  });
  function fakeWorker() {
    const worker = Object.assign(new EventEmitter(), { stdout:new PassThrough(), exitCode:null, kill:vi.fn() });
    vi.mocked(spawn).mockReturnValueOnce(worker as unknown as ReturnType<typeof spawn>);
    return worker;
  }
  it('handles split records, updates only on path changes and ignores late output after stop', () => {
    vi.useFakeTimers();
    dir = fs.mkdtempSync(path.join(os.tmpdir(),'child-watch-'));
    const file = path.join(dir,'rules.json');
    writeChildRules(file, []);
    const rules = () => JSON.parse(fs.readFileSync(file, 'utf8')).rules;
    const notify = vi.fn();
    const worker = fakeWorker();
    const discovery = new ChildDiscovery(file, ['chatgpt.exe'], notify);
    discovery.start();
    expect(rules()).toEqual([]);
    const record = JSON.stringify({watching:true,rows:[root,child,grandchild,other]}) + '\r\n';
    worker.stdout.write(record.slice(0,20));
    worker.stdout.write(record.slice(20));
    worker.stdout.write(record);
    expect(notify).toHaveBeenCalledTimes(1);
    expect(notify.mock.calls[0][0].children).toHaveLength(2);
    const patterns: string[] = rules()[0].process_path_regex;
    const matches = (file: string) => patterns.some(s => new RegExp(s.slice(4),'i').test(file));
    expect(matches(child.path)).toBe(true);
    expect(matches(grandchild.path)).toBe(true);
    expect(matches(other.path)).toBe(false);
    worker.stdout.write('{"watching":false,"rows":[]}\n');
    expect(rules()).toEqual([]);
    expect(notify.mock.lastCall?.[0].state).toBe('polling');
    discovery.stop();
    worker.stdout.write(record);
    worker.emit('exit',1);
    vi.advanceTimersByTime(30000);
    expect(spawn).toHaveBeenCalledTimes(1);
    expect(rules()).toEqual([]);
    expect(worker.kill).toHaveBeenCalled();
  });

  it('clears temporary paths on observer failure, retries, and cancels pending restarts', () => {
    vi.useFakeTimers();
    dir = fs.mkdtempSync(path.join(os.tmpdir(),'child-restart-'));
    const file = path.join(dir,'rules.json');
    const worker = fakeWorker();
    const next = fakeWorker();
    const notify = vi.fn();
    const discovery = new ChildDiscovery(file, ['chatgpt.exe'], notify);
    discovery.start();
    worker.stdout.write(JSON.stringify({watching:true,rows:[root,child]}) + '\n');
    worker.emit('exit',1);
    expect(JSON.parse(fs.readFileSync(file,'utf8')).rules).toEqual([]);
    expect(notify.mock.lastCall?.[0].state).toBe('retrying');
    vi.advanceTimersByTime(10000);
    expect(spawn).toHaveBeenCalledTimes(2);
    vi.advanceTimersByTime(20000);
    expect(next.kill).toHaveBeenCalled();
    discovery.stop();
    vi.advanceTimersByTime(30000);
    expect(spawn).toHaveBeenCalledTimes(2);
  });
});
