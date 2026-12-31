// sing-box writes the process and the final dial result on separate lines.
// Only retain executable basenames for the lifetime of a short dial attempt.
export function createTunIssueParser() {
  const owners = new Map<string, { name: string; time: number }>();
  return (line: string, now = Date.now()) => {
    const record = line.match(/^(?:[+-]\d{4}\s+)?(?:\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:\.\d+)?\s+)?(INFO|WARN|ERROR|FATAL)(?:\[\d+\])?\s+(?:\[(\d+)\s+\S+\]\s+)?(.*)$/);
    if (!record) return;
    const [, severity, id, body] = record;
    if (severity === 'INFO') {
      if (id && body.startsWith('router: found process path: ')) {
        owners.delete(id);
        const path = body.split(/, user(?: id)?: /)[0];
        const name = path.match(/[\\/]([^\\/:\r\n]{1,96}\.exe)$/i)?.[1];
        if (name) {
          if (owners.size >= 512) owners.delete(owners.keys().next().value!);
          owners.set(id, { name, time: now });
        }
      }
      return;
    }
    const owner = owners.get(id);
    const direct = body.includes('using outbound/direct[direct]:');
    const suffix = direct && owner && now - owner.time < 15_000 ? ' · 进程 ' + owner.name : '';
    const level = severity === 'FATAL' ? 'error' : 'warn';
    return { level, message: '[sing-box] ' + line + suffix } as const;
  };
}
