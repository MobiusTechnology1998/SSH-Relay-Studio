import { describe, expect, it } from 'vitest';
import { PROXY_TARGETS, targetRule } from '../src/shared/proxyTargets';
import {
  buildSingBoxTunConfig, BUILTIN_PROCESS_TUN_PRESETS, createRuleFromPreset, discoveryEntries,
  getDefaultProcessTunPrefs, tunFingerprint, upgradeTargetRules, directoryPathToSingBoxRegex,
  CHATGPT_STORE_PATH, CODEX_STORE_PATH,
} from '../src/shared/singBoxConfig';
import { ProcessTree } from '../src/main/clientA/relatedApps';

const node = { host: 'relay.example', engine: 'hysteria2', mode: 'socks5', localPort: 1080 } as const;
const preset = (id: string) => createRuleFromPreset(BUILTIN_PROCESS_TUN_PRESETS.find(p => p.id === id)!);
const prefs = getDefaultProcessTunPrefs();
const childrenFile = 'C:\\Studio\\children.json';
const system = { ...prefs, scope: 'system' as const, rules: [] };

describe('capture scope', () => {
  it.each(PROXY_TARGETS)('routes $name and tracks the selected entry only', target => {
    const rules = [preset(target.id)];
    const name = target.exe.toLowerCase();
    expect(discoveryEntries(rules)).toEqual([name]);
    expect(discoveryEntries([{...rules[0], followChildren:false}])).toEqual([]);
    const cfg = JSON.parse(buildSingBoxTunConfig(node, {...prefs, rules}, {childrenFile}).configJson);
    expect(cfg.route.final).toBe('direct');
    expect(cfg.route.rule_set[0].path).toBe(childrenFile);
    expect(cfg.outbounds.map((o: {tag: string}) => o.tag)).toEqual(['direct','relay-proxy',target.id+'-relay','child-relay']);
    const tree = new ProcessTree(new Set([name]));
    const row = (id: number, parent: number, path: string) => ({id, parent, path, born: String(id)});
    const helper = row(3, 2, 'D:\\New\\helper.exe');
    expect(tree.update([row(1,0,'C:\\Apps\\'+target.exe),row(2,1,'C:\\Windows\\System32\\cmd.exe'),
      helper, row(4,0,'C:\\Unrelated\\helper.exe')])).toEqual([helper]);
    expect(tree.update([])).toEqual([]);
  });

  it('keeps unrelated tools out of the Antigravity preset and migrates stock rules only', () => {
    const ag = preset('antigravity');
    const legacy = {...ag, enabled:false, processNames:
      'Antigravity.exe,language_server_windows_x64.exe,agy.exe,gdrive.exe,gh.exe,gdocs.exe,gsheets.exe,gslides.exe,gcalendar.exe'.split(','),
      pathRegexes:[ag.pathRegexes[0], directoryPathToSingBoxRegex('.gemini'), ag.pathRegexes[1]]};
    const custom = {...legacy, pathRegexes: [ag.pathRegexes[0], 'gemini-custom', ag.pathRegexes[1]]};
    expect(upgradeTargetRules([legacy, custom])).toEqual([{...ag, enabled:false},custom]);
    expect(ag.processNames).toEqual(['Antigravity.exe']);
    const config = buildSingBoxTunConfig(node, prefs, {childrenFile}).configJson;
    expect(config).toContain('cloudcode-pa.googleapis.com');
    expect(config).not.toContain('auth.openai.com');
  });

  it('extends the old Store package rule while keeping user-owned mixed rules separate', () => {
    const chat = {...preset('chatgpt'), pathRegexes:[CHATGPT_STORE_PATH]};
    const updated = upgradeTargetRules([chat]);
    expect(updated[0].pathRegexes).toEqual([CHATGPT_STORE_PATH, CODEX_STORE_PATH]);
    expect(upgradeTargetRules(updated)).toEqual(updated);
    expect(new RegExp(CODEX_STORE_PATH.slice(4),'i').test('C:\\Program Files\\WindowsApps\\OpenAI.Codex_1.2_x64__2p2nqsd0c76g0\\app\\codex.exe')).toBe(true);
    const mixed = {...chat, presetId:undefined, processNames:['ChatGPT.exe','other.exe']};
    expect(targetRule(PROXY_TARGETS[0],[mixed])).toBeUndefined();
  });

  it('uses remote DNS and dual stack for system capture and protects both relay addresses', () => {
    const cfg = JSON.parse(buildSingBoxTunConfig(node, {...system, rules:[preset('chrome')]}, {
      childrenFile, relayAddresses:['203.0.113.2','2001:db8::1','203.0.113.2']}).configJson);
    expect(cfg.route.final).toBe('relay-proxy');
    expect(cfg.dns.final).toBe('dns-remote');
    expect(cfg.dns.rules).toContainEqual({domain:['relay.example'],action:'route',server:'dns-local'});
    expect(cfg.route.rule_set).toBeUndefined();
    expect(cfg.inbounds[0].address).toHaveLength(2);
    expect(cfg.inbounds[0].route_exclude_address.slice(-2)).toEqual(['203.0.113.2/32','2001:db8::1/128']);
    expect(cfg.route.rules.map((r:{action:string})=>r.action)).toEqual(['hijack-dns','route','route']);
    expect(cfg.route.rules[1].ip_is_private).toBe(true);
    expect(cfg.route.rules[2].process_name).toContain('sing-box.exe');
    expect(cfg.outbounds).toHaveLength(2);
    expect(tunFingerprint(system)).not.toEqual(tunFingerprint({...system,scope:'selected'}));
    expect(tunFingerprint(system)).toEqual(tunFingerprint({...system, rules:[preset('edge')]}));
    expect(()=>buildSingBoxTunConfig(node,{...system, scope:'selected'})).toThrow();
  });

  it('rejects public UDP on TCP-only transports including fallback', () => {
    for (const built of [
      buildSingBoxTunConfig(node, system, {fallbackActive:true}),
      buildSingBoxTunConfig({...node,mode:'localForward'}, system),
      buildSingBoxTunConfig({...node,engine:'openssh'}, system),
    ]) expect(JSON.parse(built.configJson).route.rules.at(-1)).toEqual({network:'udp',action:'reject'});
  });
});
