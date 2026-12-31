import { useState } from 'react';
import { PROXY_TARGETS, matchesTargetPath, targetRule } from '../../../shared/proxyTargets';
import { BUILTIN_PROCESS_TUN_PRESETS, createRuleFromPreset } from '../../../shared/singBoxConfig';
import type { ProcessTunPrefs } from '../../../shared/types';

interface Props {
  prefs: ProcessTunPrefs;
  update: (patch: Partial<ProcessTunPrefs>) => Promise<void>;
  notify: (type: 'success' | 'error' | 'warn' | 'info', msg: string) => void;
  launch: boolean;
  blocked: boolean;
  tools: () => void;
}

export function ProxyTargets({ prefs, update, notify, launch, blocked, tools }: Props) {
  const [pending, setPending] = useState('');
  const perform = async (id: string, fn: () => Promise<void>) => {
    setPending(id);
    try { await fn(); }
    catch (error) { notify('error', (error as Error).message); }
    finally { setPending(''); }
  };
  const launchButton = (id: string, name: string) => (
    <button className="btn btn-sm" disabled={blocked || !!pending} aria-label={'启动 ' + name}
      onClick={() => perform(id, async () => {
        const result = await window.relayApi.launchEntry(id);
        notify(result.ok ? 'success' : 'error', result.message);
      })}>{pending === id ? '启动中…' : '启动 ↗'}</button>
  );
  return <>
    <div className="proxy-list">
      {PROXY_TARGETS.map(target => {
        const { id, name } = target;
        const rule = targetRule(target, prefs.rules);
        return <div key={id} className="proxy-row">
          <span className={'proxy-icon proxy-' + id} aria-hidden>{name === 'Microsoft Edge' ? 'E' : name === 'Google Chrome' ? 'C' : name === 'ChatGPT' ? 'G' : 'A'}</span>
          <div><strong>{name}</strong><small>{launch ? target.launch : target.detail}</small></div>
          {launch ? launchButton(id, name) :
            <button type="button" className="proxy-switch" role="switch" aria-label={name}
              aria-checked={!!rule?.enabled} disabled={!!pending || blocked}
              onClick={() => perform(id, () => update({ rules: rule
                ? prefs.rules.map(r => r.id === rule.id ? { ...r, enabled: !r.enabled } : r)
                : [...prefs.rules, createRuleFromPreset(BUILTIN_PROCESS_TUN_PRESETS.find(p => p.id === id)!, true)]
              }))} />}
        </div>;
      })}
      {launch && <div className="proxy-row">
        <span className="proxy-icon" aria-hidden>›_</span>
        <div><strong>Windows PowerShell</strong><small>仅当前终端及支持代理环境变量的子程序</small></div>
        {launchButton('powershell', 'Windows PowerShell')}
      </div>}
    </div>
    {launch && <>
      <details className="proxy-details"><summary>入口路径</summary>
        {PROXY_TARGETS.map(target => {
          const current = prefs.entryPaths?.[target.id];
          const set = (value: string) => update({ entryPaths: { ...prefs.entryPaths, [target.id]: value } });
          return <div key={target.id} className="proxy-row">
            <div><strong>{target.name}</strong><small>{current || '自动查找'}</small></div>
            <div className="row-wrap">
              {current && <button className="btn btn-sm" disabled={!!pending} onClick={() => set('')}>恢复自动</button>}
              <button className="btn btn-sm" disabled={!!pending} onClick={() => perform('pick', async () => {
                const exe = await window.relayApi.selectFile('选择 ' + target.exe, [{ name: target.exe, extensions: ['exe'] }]);
                if (!exe) return;
                if (matchesTargetPath(target, exe)) await set(exe);
                else notify('warn', '请选择本机的 ' + target.exe);
              })}>选择文件</button>
            </div>
          </div>;
        })}
      </details>
      <button className="btn btn-ghost btn-sm" style={{ alignSelf: 'flex-start' }} onClick={tools}>其他应用与自定义启动参数 →</button>
    </>}
  </>;
}
