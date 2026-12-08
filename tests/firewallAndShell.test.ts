import { describe, expect, it } from 'vitest';
import {
  buildPowerShellWrapper,
  execCmd,
  stripPowerShellClixmlProgress,
} from '../src/main/platform/shell';
import {
  buildAllowFirewallPortScript,
  buildAllowUdpFirewallPortRangeScript,
} from '../src/main/serverB/firewallMgr';

describe('PowerShell wrapper & CLIXML stderr handling', () => {
  it('suppresses progress stream and enforces UTF-8 output in PowerShell wrapper', () => {
    const wrapped = buildPowerShellWrapper('Write-Output "ok"');
    expect(wrapped).toContain("$ProgressPreference = 'SilentlyContinue'");
    expect(wrapped).toContain('[Console]::OutputEncoding = [System.Text.Encoding]::UTF8');
    expect(wrapped).toContain('$OutputEncoding = [System.Text.Encoding]::UTF8');
    expect(wrapped.endsWith('Write-Output "ok"')).toBe(true);
  });

  it('strips truncated progress-only CLIXML dumps completely', () => {
    const sample = `#< CLIXML
<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"><Obj S="progress" RefId="0"><TN RefId="0"><T>System.Management.Automation.PSCustomObject</T></TN><MS><I64 N="SourceId">1</I64><PR N="Record"><AV>正在准备首次使用模块。</AV></PR></MS></Obj><Obj S="progress" RefId="92"><MS><I64 N="SourceId">93</I64><PR N="Record"><AV>Get-NetFirewallPortFilter -ErrorAction SilentlyContinue</AV><SD>`;

    expect(stripPowerShellClixmlProgress(sample)).toBe('');
  });

  it('extracts and decodes real Error records from CLIXML while stripping progress noise', () => {
    const sample = `#< CLIXML
<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04"><Obj S="progress" RefId="0"><MS><I64 N="SourceId">1</I64></MS></Obj><S S="Error">New-NetFirewallRule : Access is denied &lt;0x5&gt;._x000D__x000A_</S><S S="Error">At line:1 char:1_x000D__x000A_</S></Objs>`;

    expect(stripPowerShellClixmlProgress(sample)).toBe(
      'New-NetFirewallRule : Access is denied <0x5>.\nAt line:1 char:1'
    );
  });

  it('leaves normal non-CLIXML stderr untouched', () => {
    const raw = 'OpenSSH_for_Windows_9.8p1, LibreSSL 3.9.2\n';
    expect(stripPowerShellClixmlProgress(raw)).toBe(raw);
  });

  it('reports an explicit timeout error when a subprocess exceeds timeoutMs', async () => {
    const res = await execCmd(process.execPath, ['-e', 'setTimeout(() => {}, 10000)'], {
      timeoutMs: 250,
    });
    expect(res.code).not.toBe(0);
    expect(res.stderr).toContain('命令执行超时');
    expect(res.stderr).toContain('250ms');
  });
});

describe('buildAllowFirewallPortScript', () => {
  it('uses a single bulk Get-NetFirewallPortFilter query instead of N+1 per-rule lookups', () => {
    const script = buildAllowFirewallPortScript({
      protocol: 'TCP',
      port: 53622,
      ruleName: 'SSH-Port-53622',
      displayName: 'OpenSSH Server (TCP 53622)',
    });

    // Must not fetch all inbound rules and pipe each rule to Get-NetFirewallPortFilter
    expect(script).not.toContain('$allInbound');
    expect(script).not.toContain('$r | Get-NetFirewallPortFilter');

    // Must query port filters in bulk first, then resolve associated rules only for matches
    expect(script).toContain('Get-NetFirewallPortFilter -ErrorAction SilentlyContinue | Where-Object');
    expect(script).toContain("($_.Protocol -eq 'TCP' -or $_.Protocol -eq 'Any')");
    expect(script).toContain("($_.LocalPort -contains '53622' -or $_.LocalPort -eq '53622')");
    expect(script).toContain('Get-NetFirewallRule -AssociatedNetFirewallPortFilter $pf');

    // Must handle idempotent REUSED / ENABLED / CREATED outcomes and stale same-name collisions
    expect(script).toContain('Write-Output "REUSED:$($matchingEnabled.Name)"');
    expect(script).toContain('Write-Output "ENABLED:$($matchingDisabled.Name)"');
    expect(script).toContain("Remove-NetFirewallRule -Name 'SSH-Port-53622'");
    expect(script).toContain(
      "New-NetFirewallRule -Name 'SSH-Port-53622' -DisplayName 'OpenSSH Server (TCP 53622)' -Enabled True -Direction Inbound -Protocol TCP -Action Allow -LocalPort 53622"
    );
    expect(script).toContain('Write-Output "CREATED:SSH-Port-53622"');
  });

  it('supports UDP protocol rules for QUIC / Hysteria2', () => {
    const script = buildAllowFirewallPortScript({
      protocol: 'UDP',
      port: 53622,
      ruleName: 'Hysteria2-UDP-53622',
      displayName: 'SSH Relay Studio QUIC (UDP 53622)',
    });

    expect(script).toContain("($_.Protocol -eq 'UDP' -or $_.Protocol -eq 'Any')");
    expect(script).toContain('-Protocol UDP -Action Allow -LocalPort 53622');
    expect(script).toContain('Write-Output "CREATED:Hysteria2-UDP-53622"');
  });

  it('builds idempotent UDP port range firewall script for QUIC port hopping', () => {
    const script = buildAllowUdpFirewallPortRangeScript({
      portTokens: ['53623-53642'],
      ruleName: 'Hysteria2-UDP-HopRange',
      displayName: 'SSH Relay Studio QUIC Port Hopping (UDP 53623-53642)',
    });

    expect(script).toContain("$targetPorts = @('53623-53642')");
    expect(script).toContain(
      "New-NetFirewallRule -Name 'Hysteria2-UDP-HopRange' -DisplayName 'SSH Relay Studio QUIC Port Hopping (UDP 53623-53642)' -Enabled True -Direction Inbound -Protocol UDP -Action Allow -LocalPort $targetPorts"
    );
    expect(script).toContain('Write-Output "REUSED:Hysteria2-UDP-HopRange"');
    expect(script).toContain('Write-Output "CREATED:Hysteria2-UDP-HopRange"');
  });
});
