const NO_BACKEND = [3, 5, 10, 15, 30];
const SSH_HEALTHY = [15, 30, 60, 120, 300];

// Each fallback pool owns one scheduler. Never overlap temporary clients or
// let a completed probe from a previous network switch the active session.
export class QuicRecovery {
  private timer?: NodeJS.Timeout;
  private inFlight?: AbortController;
  private cleanup: Promise<void> = Promise.resolve();
  private healthy?: boolean;
  private step = 0;
  private immediate = false;

  constructor(
    private readonly probe: (signal: AbortSignal) => Promise<boolean>,
    private readonly recovered: () => void,
  ) {}

  update(healthy: boolean, immediate = false) {
    if (this.healthy === healthy && !immediate) return;
    clearTimeout(this.timer);
    this.healthy = healthy;
    this.step = 0;
    this.immediate = immediate;
    if (immediate) this.inFlight?.abort();
    if (!this.inFlight) this.schedule();
  }

  stop() {
    clearTimeout(this.timer);
    this.healthy = undefined;
    this.inFlight?.abort();
    return this.cleanup;
  }

  private schedule() {
    if (this.healthy === undefined) return;
    const delays = this.healthy ? SSH_HEALTHY : NO_BACKEND;
    const delay = this.immediate ? 0 : delays[Math.min(this.step++, delays.length - 1)];
    this.immediate = false;
    this.timer = setTimeout(() => { this.cleanup = this.check(); }, delay * 1000);
  }

  private async check() {
    const controller = new AbortController();
    this.inFlight = controller;
    let ok = false;
    try {
      ok = await this.probe(controller.signal);
    } catch {
      // A failed probe leaves SSH in service.
    } finally {
      this.inFlight = undefined;
    }
    if (ok && !controller.signal.aborted && this.healthy !== undefined) {
      this.healthy = undefined;
      this.recovered();
    } else {
      this.schedule();
    }
  }
}
