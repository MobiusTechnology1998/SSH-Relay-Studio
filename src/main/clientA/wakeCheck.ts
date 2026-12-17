// A wake check supersedes any probe that started before sleep. Periodic
// checks resume only after the wake sequence has finished.
export class WakeCheck {
  private timer?: NodeJS.Timeout;
  private generation = 0;
  private busy = false;

  pauseUntilWake(): void {
    this.cancel();
    this.busy = true;
  }

  cancel(): void {
    clearTimeout(this.timer);
    this.generation++;
    this.busy = false;
  }

  async run(probe: (current: () => boolean) => Promise<boolean>, wake = false): Promise<void> {
    if (wake) this.cancel();
    if (this.busy) return;
    this.busy = true;
    const generation = this.generation;
    const current = () => this.generation === generation;
    let retry = false;
    try {
      retry = !(await probe(current)) && wake && current();
      if (retry) {
        this.timer = setTimeout(() => {
          if (!current()) return;
          this.busy = false;
          void this.run(probe);
        }, 4000);
      }
    } finally {
      if (current() && !retry) this.busy = false;
    }
  }
}
