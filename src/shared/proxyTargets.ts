import type { ProcessTunRule, ProxiedAppProfile } from './types';

// One catalog feeds the capture policies, launch planner and UI. A target
// cannot supply an executable command or load code via configuration.
export const PROXY_TARGETS = [
  { id: 'chatgpt', name: 'ChatGPT', exe: 'ChatGPT.exe', kind: 'desktop',
    detail: '桌面客户端与 Codex 助手', launch: '使用原有账号，需先退出桌面版' },
  { id: 'antigravity', name: 'Antigravity', exe: 'Antigravity.exe', kind: 'desktop',
    detail: '编辑器、语言服务与插件', launch: '使用独立的编辑器数据目录' },
  { id: 'edge', name: 'Microsoft Edge', exe: 'msedge.exe', kind: 'browser',
    detail: '所有 Edge 窗口，不含 WebView2', launch: '独立浏览器资料，保留登录状态' },
  { id: 'chrome', name: 'Google Chrome', exe: 'chrome.exe', kind: 'browser',
    detail: '所有 Chrome 窗口', launch: '独立浏览器资料，保留登录状态' },
] as const;

export type ProxyTarget = typeof PROXY_TARGETS[number];
export type ProxyTargetId = ProxyTarget['id'];
export const findTarget = (id: string) => PROXY_TARGETS.find(t => t.id === id);

export function targetRule(target: ProxyTarget, rules: ProcessTunRule[]) {
  // Do not silently toggle a custom rule which also controls unrelated programs.
  return rules.find(r => r.presetId === target.id) ?? rules.find(r =>
    !r.presetId && r.processNames?.length === 1 && !r.directoryPaths?.length && !r.pathRegexes?.length && r.processNames[0].toLowerCase() === target.exe.toLowerCase());
}

export function targetProfile(target: ProxyTarget, exePath: string): ProxiedAppProfile {
  return {
    id: 'builtin-' + target.id, name: target.name, exePath, launchMode: 'chromiumArgs',
    isolatedProfile: target.id !== 'chatgpt',
  };
}

export function matchesTargetPath(target: ProxyTarget, path: string) {
  return /^[a-z]:[\\/]/i.test(path) && path.split(/[\\/]/).pop()?.toLowerCase() === target.exe.toLowerCase();
}
