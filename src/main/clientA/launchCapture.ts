import type { AppSettings, TunnelStatus } from '../../shared/types';

// A launch request belongs to the initial node only. The tunnel may first
// wait for Wi-Fi or fall back to SSH before publishing a usable connection.
export class LaunchCapture {
  private pending?: string;

  arm(nodeId: string, settings: AppSettings) {
    this.pending = settings.role === 'clientA' && settings.autoConnectOnLaunch && settings.autoCaptureOnLaunch
      ? nodeId : undefined;
  }

  cancel() {
    this.pending = undefined;
  }

  take(status: TunnelStatus, settings: AppSettings): string | undefined {
    const id = this.pending;
    if (!id) return;
    if (status.nodeId !== id || status.state === 'disconnected' || status.state === 'error' ||
        settings.role !== 'clientA' || !settings.autoConnectOnLaunch || !settings.autoCaptureOnLaunch) {
      this.cancel();
      return;
    }
    if (status.state !== 'connected' || status.waitingForNetwork || status.healthyWorkers < 1) return;
    // Consume before calling start(). Metrics and subsequent reconnects must
    // never re-enable capture after a manual stop or failed preflight.
    this.cancel();
    return id;
  }
}
