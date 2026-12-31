import type { LoginProbe } from './loginProbe';

// sing-box INFO records describe routing decisions, not HTTP success.
// Keep connection IDs briefly, without logging usernames or executable paths.
type App = 'ChatGPT' | 'Edge' | 'Chrome' | 'Antigravity' | 'Codex' | '子进程' | '登录诊断';
interface TraceOptions {
  edgeRouting?: boolean;
  chatGptRouting?: boolean;
  chromeRouting?: boolean;
  antigravityRouting?: boolean;
  codexRouting?: boolean;
  matchCodexName?: boolean;
  probe?: LoginProbe;
}

function remember<T>(map: Map<string, T>, key: string, value: T) {
  if (map.size >= 256) map.delete(map.keys().next().value!);
  map.set(key, value);
}

export function createAppRouteTrace({ edgeRouting, chatGptRouting = true, chromeRouting, antigravityRouting, codexRouting, matchCodexName, probe }: TraceOptions = {}) {
  const processes = new Map<string, { app: App; time: number; owner?: { name: string } }>();
  const recent = new Map<string, number>();

  return (line: string, now = Date.now()) => {
    const record = line.match(/\bINFO\s+\[(\d+)\s+\S+\]\s+(.+)$/);
    if (!record) return;
    const [, id, message] = record;
    if (message.startsWith('router: found process path: ')) {
      processes.delete(id);
      const path = message.slice('router: found process path: '.length).split(/, user(?: id)?: /)[0];
      const owner = probe?.identify(path);
      if (owner) {
        remember(processes, id, { app: '登录诊断', time: now, owner });
        return;
      }
      const exe = message.match(/[\\/](ChatGPT|msedge|chrome|antigravity|codex)\.exe(?:, user(?: id)?:|$)/i)?.[1];
      const name = exe?.toLowerCase();
      if (name === 'chatgpt' && chatGptRouting) remember(processes, id, { app: 'ChatGPT', time: now });
      if (name === 'msedge' && edgeRouting) remember(processes, id, { app: 'Edge', time: now });
      if (name === 'chrome' && chromeRouting) remember(processes, id, { app: 'Chrome', time: now });
      if (name === 'antigravity' && antigravityRouting) remember(processes, id, { app: 'Antigravity', time: now });
      if (name === 'codex') remember(processes, id, { app: 'Codex', time: now });
      return;
    }
    const outbound = message.match(/^outbound\/\w+\[(chatgpt-relay|edge-relay|chrome-relay|antigravity-relay|codex-relay|child-relay|relay-proxy|direct)\]: outbound (?:packet )?connection to (\S+:443)$/);
    const preMatch = message.match(/^router: pre-match: forward \w+ connection from \S+ to (\S+:443) via outbound\/\w+\[(chatgpt-relay|edge-relay|chrome-relay|antigravity-relay|codex-relay|child-relay|relay-proxy|direct)\]$/);
    const tag = outbound?.[1] ?? preMatch?.[2];
    const target = outbound?.[2] ?? preMatch?.[1];
    if (!tag || !target) return;
    const seen = processes.get(id);
    processes.delete(id);
    const fresh = seen && now - seen.time <= 10000 ? seen : undefined;
    const owner = fresh?.owner && probe?.isCurrent(fresh.owner) ? fresh.owner.name : undefined;
    let app: App | undefined;
    if (owner) app = '登录诊断';
    else if (tag === 'chatgpt-relay') app = 'ChatGPT';
    else if (tag === 'edge-relay' && edgeRouting) app = 'Edge';
    else if (tag === 'chrome-relay' && chromeRouting) app = 'Chrome';
    else if (tag === 'antigravity-relay' && antigravityRouting) app = 'Antigravity';
    else if (tag === 'codex-relay' && codexRouting) app = 'Codex';
    else if (tag === 'child-relay') app = fresh?.app === 'Codex' ? 'Codex' : '子进程';
    else if (fresh?.app !== '登录诊断' && (fresh?.app !== 'Codex' || matchCodexName)) app = fresh?.app;
    if (!app) return;
    const key = [app, owner, tag, target].join('/');
    if (now - (recent.get(key) ?? -Infinity) < 15000) return;
    remember(recent, key, now);
    return { app, direct: tag === 'direct', target, ...(owner ? { owner } : {}) };
  };
}
