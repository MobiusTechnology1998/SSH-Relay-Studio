import { describe, expect, it } from 'vitest';
import {
  createLineSplitter,
  parseHysteriaLogLine,
  stripAnsi,
} from '../src/shared/hysteriaLogParser';

describe('hysteriaLogParser', () => {
  it('strips ANSI escape sequences cleanly', () => {
    const raw = '2026-12-01T03:01:46+08:00\t\x1b[33mWARN\x1b[0m\tTCP error';
    expect(stripAnsi(raw)).toBe('2026-12-01T03:01:46+08:00\tWARN\tTCP error');
  });

  it('splits multi-line and partial chunks cleanly with createLineSplitter', () => {
    const received: string[] = [];
    const splitter = createLineSplitter((line) => received.push(line));

    splitter.push('line1\r\nline2\npart');
    splitter.push('ial-line3\n\n  line4  \nlast-without-newline');
    expect(received).toEqual(['line1', 'line2', 'partial-line3', 'line4']);

    splitter.flush();
    expect(received).toEqual([
      'line1',
      'line2',
      'partial-line3',
      'line4',
      'last-without-newline',
    ]);
  });

  it('formats server INFO events accurately instead of labeling them WARN', () => {
    const connected = parseHysteriaLogLine(
      '2026-12-01T05:01:16+08:00\t\x1b[34mINFO\x1b[0m\tclient connected\t{"addr": "112.91.70.130:55081", "id": "user", "tx": 25000000}',
      'server'
    );
    expect(connected).toEqual({
      level: 'info',
      message: '[QUIC] 客户端已连接 112.91.70.130:55081 (tx=200 Mbps)',
      isErrorLike: false,
    });

    const disconnected = parseHysteriaLogLine(
      '2026-12-01T05:01:47+08:00\t\x1b[34mINFO\x1b[0m\tclient disconnected\t{"addr": "112.91.70.130:55081", "id": "user", "error": "accepting stream failed: timeout: no recent network activity"}',
      'server'
    );
    expect(disconnected).toEqual({
      level: 'info',
      message: '[QUIC] 客户端已断开 112.91.70.130:55081 (空闲超时)',
      isErrorLike: false,
    });
  });

  it('suppresses routine server per-stream noise while elevating loopback failures', () => {
    // 1. Browser canceled stream -> suppressed
    expect(
      parseHysteriaLogLine(
        '2026-12-01T10:41:47+08:00\t\x1b[33mWARN\x1b[0m\tTCP error\t{"addr": "119.91.214.146:61772", "id": "user", "reqAddr": "play.google.com:443", "error": "writeto tcp4 10.3.4.6:50578->142.251.151.7:443: stream 220 canceled by remote with error code 0"}',
        'server'
      )
    ).toBeNull();

    // 2. Cascaded idle timeout on streams -> suppressed (client disconnected already covers it)
    expect(
      parseHysteriaLogLine(
        '2026-12-01T03:01:46+08:00\t\x1b[33mWARN\x1b[0m\tTCP error\t{"addr": "112.91.70.130:65492", "id": "user", "reqAddr": "chatgpt.com:443", "error": "readfrom tcp4 10.3.4.6:52607->172.64.155.209:443: timeout: no recent network activity"}',
        'server'
      )
    ).toBeNull();

    // 3. Remote host forcibly closed idle TCP connection -> suppressed
    expect(
      parseHysteriaLogLine(
        '2026-12-07T07:47:43+08:00\t\x1b[33mWARN\x1b[0m\tTCP error\t{"addr": "112.91.70.130:56893", "id": "user", "reqAddr": "login.microsoftonline.com:443", "error": "writeto tcp4 10.3.4.6:59323->40.126.35.86:443: read tcp4 10.3.4.6:59323->40.126.35.86:443: wsarecv: An existing connection was forcibly closed by the remote host."}',
        'server'
      )
    ).toBeNull();

    // 4. Local sshd health probe refused -> elevated to error
    const loopbackErr = parseHysteriaLogLine(
      '2026-12-08T02:03:42+08:00\t\x1b[33mWARN\x1b[0m\tTCP error\t{"addr": "112.91.70.130:65258", "id": "user", "reqAddr": "127.0.0.1:53622", "error": "dial tcp4 127.0.0.1:53622: connectex: No connection could be made because the target machine actively refused it."}',
      'server'
    );
    expect(loopbackErr?.level).toBe('error');
    expect(loopbackErr?.isErrorLike).toBe(true);
    expect(loopbackErr?.message).toContain('本机端口转发失败 127.0.0.1:53622');

    // 5. Upstream dial/resolve error -> kept cleanly as warn
    const dialErr = parseHysteriaLogLine(
      '2026-12-07T07:46:57+08:00\t\x1b[33mWARN\x1b[0m\tTCP error\t{"addr": "112.91.70.130:56893", "id": "user", "reqAddr": "ads.yieldmo.com:443", "error": "dial tcp4 46.137.199.166:443: i/o timeout"}',
      'server'
    );
    expect(dialErr?.level).toBe('warn');
    expect(dialErr?.message).toContain('ads.yieldmo.com:443');
    expect(dialErr?.message).toContain('i/o timeout');
  });

  it('parses client INFO/SUCCESS/ERROR lines cleanly without treating INFO as error', () => {
    const mode = parseHysteriaLogLine(
      '2026-12-08T07:46:30+08:00\t\x1b[34mINFO\x1b[0m\tclient mode',
      'client'
    );
    expect(mode).toEqual({
      level: 'info',
      message: '[QUIC] 客户端进程已启动',
      isErrorLike: false,
    });

    const connected = parseHysteriaLogLine(
      '2026-12-08T07:46:31+08:00\t\x1b[34mINFO\x1b[0m\tconnected to server\t{"addr": "43.134.84.168:53623", "udpEnabled": true, "tx": 6250000}',
      'client'
    );
    expect(connected).toEqual({
      level: 'success',
      message: '[QUIC] 已连接服务端 43.134.84.168:53623 (UDP=开, 上行=50 Mbps)',
      isConnected: true,
      isErrorLike: false,
    });

    const listening = parseHysteriaLogLine(
      '2026-12-08T07:46:31+08:00\t\x1b[34mINFO\x1b[0m\tSOCKS5 server listening\t{"addr": "127.0.0.1:61205"}',
      'client'
    );
    expect(listening).toEqual({
      level: 'info',
      message: '[QUIC] 本地 SOCKS5 监听就绪 (127.0.0.1:61205)',
      isErrorLike: false,
    });

    const fatal = parseHysteriaLogLine(
      '2026-12-08T07:46:31+08:00\t\x1b[31mFATAL\x1b[0m\tfailed to connect\t{"error": "authentication failed"}',
      'client'
    );
    expect(fatal).toEqual({
      level: 'error',
      message: '[QUIC] failed to connect: authentication failed',
      isErrorLike: true,
    });
  });
});
