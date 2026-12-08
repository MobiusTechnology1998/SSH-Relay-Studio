import type { ActionResult, FirewallRuleInfo } from '../../shared/types';
import { logger } from '../logger';
import { IS_WINDOWS, runPowerShell } from '../platform/shell';

export async function listSshFirewallRules(): Promise<FirewallRuleInfo[]> {
  if (!IS_WINDOWS) {
    return [];
  }

  const psScript = `
    $rules = Get-NetFirewallRule -Direction Inbound -ErrorAction SilentlyContinue |
      Where-Object {
        $_.Name -like '*OpenSSH*' -or
        $_.Name -like 'SSH-Port-*' -or
        $_.Name -like 'Hysteria2-UDP-*' -or
        $_.DisplayName -like '*OpenSSH*'
      }
    $result = @()
    foreach ($r in $rules) {
      $pf = $r | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
      $result += [PSCustomObject]@{
        name = $r.Name
        displayName = $r.DisplayName
        enabled = ($r.Enabled.ToString() -eq 'True')
        action = $r.Action.ToString()
        localPort = if ($pf -and $pf.LocalPort) { ($pf.Protocol + ' ' + ($pf.LocalPort -join ',')) } else { '' }
      }
    }
    ConvertTo-Json -InputObject $result -Compress
  `;

  const res = await runPowerShell(psScript, 20000);
  if (res.code !== 0 || !res.stdout.trim()) {
    return [];
  }

  try {
    const parsed = JSON.parse(res.stdout.trim());
    return Array.isArray(parsed) ? parsed : [parsed];
  } catch {
    return [];
  }
}

/**
 * Builds an idempotent PowerShell script to allow an inbound TCP or UDP port without N+1 CIM queries.
 * Queries Get-NetFirewallPortFilter once in bulk, filters in memory, and only resolves associated rules
 * for the few matching port filters.
 */
export function buildAllowFirewallPortScript(params: {
  protocol: 'TCP' | 'UDP';
  port: number;
  ruleName: string;
  displayName: string;
}): string {
  const { protocol, port, ruleName, displayName } = params;
  return `
    $ErrorActionPreference = 'Stop'
    $matchingEnabled = $null
    $matchingDisabled = $null

    $matchingFilters = @(Get-NetFirewallPortFilter -ErrorAction SilentlyContinue | Where-Object {
      ($_.Protocol -eq '${protocol}' -or $_.Protocol -eq 'Any') -and
      ($_.LocalPort -contains '${port}' -or $_.LocalPort -eq '${port}')
    })

    foreach ($pf in $matchingFilters) {
      $rulesForFilter = @(Get-NetFirewallRule -AssociatedNetFirewallPortFilter $pf -ErrorAction SilentlyContinue)
      foreach ($r in $rulesForFilter) {
        if ($r.Direction.ToString() -eq 'Inbound' -and $r.Action.ToString() -eq 'Allow') {
          if ($r.Enabled.ToString() -eq 'True') {
            $matchingEnabled = $r
            break
          } elseif ($null -eq $matchingDisabled) {
            $matchingDisabled = $r
          }
        }
      }
      if ($null -ne $matchingEnabled) { break }
    }

    if ($null -ne $matchingEnabled) {
      Write-Output "REUSED:$($matchingEnabled.Name)"
    } elseif ($null -ne $matchingDisabled) {
      Enable-NetFirewallRule -Name $matchingDisabled.Name
      Write-Output "ENABLED:$($matchingDisabled.Name)"
    } else {
      $staleSameName = Get-NetFirewallRule -Name '${ruleName}' -ErrorAction SilentlyContinue
      if ($null -ne $staleSameName) {
        Remove-NetFirewallRule -Name '${ruleName}' -ErrorAction SilentlyContinue
      }
      New-NetFirewallRule -Name '${ruleName}' -DisplayName '${displayName}' -Enabled True -Direction Inbound -Protocol ${protocol} -Action Allow -LocalPort ${port} | Out-Null
      Write-Output "CREATED:${ruleName}"
    }
  `;
}

export async function allowFirewallPort(port: number): Promise<ActionResult> {
  if (!IS_WINDOWS) {
    return { ok: false, message: '仅支持在 Windows 设备 B 上配置系统防火墙' };
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { ok: false, message: `无效端口号: ${port}` };
  }

  const ruleName = port === 22 ? 'OpenSSH-Server-In-TCP' : `SSH-Port-${port}`;
  const displayName =
    port === 22 ? 'OpenSSH Server (sshd)' : `OpenSSH Server (TCP ${port})`;

  // Fact-first idempotent rule management:
  // 1. If any enabled Inbound Allow rule already covers TCP <port>, reuse it without creating duplicates.
  // 2. If a disabled Inbound Allow rule already exists for TCP <port>, re-enable it in place.
  // 3. Only create a new rule if none exists.
  const psScript = buildAllowFirewallPortScript({
    protocol: 'TCP',
    port,
    ruleName,
    displayName,
  });

  const res = await runPowerShell(psScript, 30000);
  if (res.code !== 0) {
    const msg = `放行防火墙端口 ${port} 失败: ${res.stderr.trim() || res.stdout.trim()}`;
    logger.error('serverB', msg);
    return { ok: false, message: msg };
  }

  const out = res.stdout.trim();
  if (out.startsWith('REUSED:')) {
    const existingName = out.slice('REUSED:'.length);
    logger.info('serverB', `防火墙 TCP ${port} 已有生效放行规则 (${existingName})，跳过重复创建`);
    return {
      ok: true,
      message: `TCP ${port} 已有生效放行规则 (${existingName})，无需重复添加`,
    };
  }
  if (out.startsWith('ENABLED:')) {
    const existingName = out.slice('ENABLED:'.length);
    logger.success('serverB', `已重新启用已有防火墙规则 ${existingName} (TCP ${port})`);
    return {
      ok: true,
      message: `已启用既有防火墙规则 ${existingName} (TCP ${port})`,
    };
  }

  logger.success('serverB', `已放行 Windows 防火墙入站规则 ${ruleName} (TCP ${port})`);
  return {
    ok: true,
    message: `已放行 Windows 防火墙 TCP ${port} 端口（规则名: ${ruleName}）`,
  };
}

export async function allowUdpFirewallPort(port: number): Promise<ActionResult> {
  if (!IS_WINDOWS) {
    return { ok: false, message: '仅支持在 Windows 设备 B 上配置系统防火墙' };
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { ok: false, message: `无效 UDP 端口号: ${port}` };
  }

  const ruleName = `Hysteria2-UDP-${port}`;
  const displayName = `SSH Relay Studio QUIC (UDP ${port})`;

  const psScript = buildAllowFirewallPortScript({
    protocol: 'UDP',
    port,
    ruleName,
    displayName,
  });

  const res = await runPowerShell(psScript, 30000);
  if (res.code !== 0) {
    const msg = `放行防火墙 UDP 端口 ${port} 失败: ${res.stderr.trim() || res.stdout.trim()}`;
    logger.error('serverB', msg);
    return { ok: false, message: msg };
  }

  const out = res.stdout.trim();
  if (out.startsWith('REUSED:')) {
    const existingName = out.slice('REUSED:'.length);
    logger.info('serverB', `防火墙 UDP ${port} 已有生效放行规则 (${existingName})，跳过重复创建`);
    return {
      ok: true,
      message: `UDP ${port} 已有生效放行规则 (${existingName})，无需重复添加`,
    };
  }
  if (out.startsWith('ENABLED:')) {
    const existingName = out.slice('ENABLED:'.length);
    logger.success('serverB', `已重新启用已有防火墙规则 ${existingName} (UDP ${port})`);
    return {
      ok: true,
      message: `已启用既有防火墙规则 ${existingName} (UDP ${port})`,
    };
  }

  logger.success('serverB', `已放行 Windows 防火墙入站规则 ${ruleName} (UDP ${port})`);
  return {
    ok: true,
    message: `已放行 Windows 防火墙 UDP ${port} 端口（规则名: ${ruleName}）`,
  };
}

/**
 * Builds an idempotent PowerShell script to allow an inbound UDP port range / multi-port spec
 * (e.g. `['53623-53642']` or `['443', '53623-53642']`) for QUIC port hopping on Windows Server B.
 */
export function buildAllowUdpFirewallPortRangeScript(params: {
  portTokens: string[];
  ruleName: string;
  displayName: string;
}): string {
  const { portTokens, ruleName, displayName } = params;
  const safeTokens = portTokens.map((t) => t.trim()).filter((t) => /^\d+(?:-\d+)?$/.test(t));
  if (safeTokens.length === 0) {
    throw new Error('UDP 防火墙端口范围不能为空');
  }
  const psPortArray = `@(${safeTokens.map((t) => `'${t}'`).join(', ')})`;
  const expectedKey = safeTokens.join(',');

  return `
    $ErrorActionPreference = 'Stop'
    $targetPorts = ${psPortArray}
    $existing = Get-NetFirewallRule -Name '${ruleName}' -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
      $pf = $existing | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
      $currentKey = if ($pf -and $pf.LocalPort) { (($pf.LocalPort) -join ',') } else { '' }
      if ($existing.Direction.ToString() -eq 'Inbound' -and $existing.Action.ToString() -eq 'Allow' -and $pf.Protocol -eq 'UDP' -and $currentKey -eq '${expectedKey}') {
        if ($existing.Enabled.ToString() -eq 'True') {
          Write-Output "REUSED:${ruleName}"
          exit 0
        } else {
          Enable-NetFirewallRule -Name '${ruleName}'
          Write-Output "ENABLED:${ruleName}"
          exit 0
        }
      }
      Remove-NetFirewallRule -Name '${ruleName}' -ErrorAction SilentlyContinue
    }
    New-NetFirewallRule -Name '${ruleName}' -DisplayName '${displayName}' -Enabled True -Direction Inbound -Protocol UDP -Action Allow -LocalPort $targetPorts | Out-Null
    Write-Output "CREATED:${ruleName}"
  `;
}

export async function allowUdpFirewallPortRange(
  portTokens: string[]
): Promise<ActionResult> {
  if (!IS_WINDOWS) {
    return { ok: false, message: '仅支持在 Windows 设备 B 上配置系统防火墙' };
  }
  const safeTokens = portTokens.map((t) => t.trim()).filter((t) => /^\d+(?:-\d+)?$/.test(t));
  if (safeTokens.length === 0) {
    return { ok: false, message: '无效 UDP 端口范围' };
  }

  const label = safeTokens.join(',');
  const ruleName = 'Hysteria2-UDP-HopRange';
  const displayName = `SSH Relay Studio QUIC Port Hopping (UDP ${label})`;

  const psScript = buildAllowUdpFirewallPortRangeScript({
    portTokens: safeTokens,
    ruleName,
    displayName,
  });

  const res = await runPowerShell(psScript, 30000);
  if (res.code !== 0) {
    const msg = `放行防火墙 UDP 端口区间 ${label} 失败: ${res.stderr.trim() || res.stdout.trim()}`;
    logger.error('serverB', msg);
    return { ok: false, message: msg };
  }

  const out = res.stdout.trim();
  if (out.startsWith('REUSED:')) {
    logger.info('serverB', `防火墙 UDP 端口跳跃区间 ${label} 已有生效放行规则 (${ruleName})，跳过重复创建`);
    return {
      ok: true,
      message: `UDP ${label} 已有生效放行规则 (${ruleName})`,
    };
  }
  if (out.startsWith('ENABLED:')) {
    logger.success('serverB', `已重新启用防火墙 UDP 端口跳跃规则 ${ruleName} (UDP ${label})`);
    return {
      ok: true,
      message: `已启用防火墙规则 ${ruleName} (UDP ${label})`,
    };
  }

  logger.success('serverB', `已放行 Windows 防火墙 UDP 端口跳跃区间 ${label}（规则名: ${ruleName}）`);
  return {
    ok: true,
    message: `已放行 Windows 防火墙 UDP ${label}（规则名: ${ruleName}）`,
  };
}

/**
 * Precisely disables ONLY the old port 22 OpenSSH firewall rule(s) without ever touching
 * custom high-port rules such as SSH-Port-53622 (per ssh.md section 4.1 step 5).
 */
export async function disablePort22FirewallRule(): Promise<ActionResult> {
  if (!IS_WINDOWS) {
    return { ok: false, message: '仅支持在 Windows 设备 B 上禁用防火墙规则' };
  }

  const psScript = `
    $ErrorActionPreference = 'Stop'
    $disabled = @()
    $rules = Get-NetFirewallRule -Direction Inbound -ErrorAction SilentlyContinue |
      Where-Object { $_.DisplayName -eq 'OpenSSH Server (sshd)' -or $_.Name -eq 'OpenSSH-Server-In-TCP' }
    foreach ($r in $rules) {
      $pf = $r | Get-NetFirewallPortFilter -ErrorAction SilentlyContinue
      if ($null -eq $pf -or $pf.LocalPort -contains '22' -or $pf.LocalPort -eq '22') {
        Disable-NetFirewallRule -Name $r.Name
        $disabled += $r.Name
      }
    }
    Write-Output ($disabled -join ',')
  `;

  const res = await runPowerShell(psScript, 20000);
  if (res.code !== 0) {
    const msg = `禁用旧 22 端口规则失败: ${res.stderr.trim() || res.stdout.trim()}`;
    logger.error('serverB', msg);
    return { ok: false, message: msg };
  }

  const countText = res.stdout.trim();
  logger.success(
    'serverB',
    countText
      ? `已精准禁用旧 22 端口防火墙规则: ${countText}`
      : '未发现处于启用状态的 22 端口默认规则'
  );
  return {
    ok: true,
    message: countText
      ? `已精准禁用旧 22 端口防火墙规则 (${countText})，高位端口规则未受影响。`
      : '未发现需要禁用的 22 端口规则（或已处于禁用状态）',
  };
}
