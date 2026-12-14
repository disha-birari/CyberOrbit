import net from 'node:net';

export interface RedisHealthSnapshot {
  configured: boolean;
  connected: boolean;
  stream_lag: number | null;
  quarantine_count: number | null;
  worker_heartbeat_age_sec: number | null;
  error?: string;
}

function sendRespCommands(
  host: string,
  port: number,
  commands: string[][],
  timeoutMs = 1500
): Promise<Array<string | number | null>> {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host, port });
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error('Redis probe timeout'));
    }, timeoutMs);

    let buffer = '';
    const results: Array<string | number | null> = [];

    const parseNext = () => {
      while (buffer.length > 0 && results.length < commands.length) {
        const crlf = buffer.indexOf('\r\n');
        if (crlf === -1) break;
        const prefix = buffer[0];
        const line = buffer.slice(1, crlf);
        if (prefix === '+' || prefix === '-') {
          buffer = buffer.slice(crlf + 2);
          results.push(prefix === '+' ? line : null);
        } else if (prefix === ':') {
          buffer = buffer.slice(crlf + 2);
          results.push(Number(line));
        } else if (prefix === '$') {
          const len = Number(line);
          if (len === -1) {
            buffer = buffer.slice(crlf + 2);
            results.push(null);
          } else {
            const totalNeed = crlf + 2 + len + 2;
            if (buffer.length < totalNeed) break;
            results.push(buffer.slice(crlf + 2, crlf + 2 + len));
            buffer = buffer.slice(totalNeed);
          }
        } else {
          buffer = buffer.slice(crlf + 2);
          results.push(null);
        }
      }
      if (results.length >= commands.length) {
        clearTimeout(timer);
        socket.end();
        resolve(results);
      }
    };

    socket.on('connect', () => {
      const payload = commands
        .map((args) => `*${args.length}\r\n${args.map((a) => `$${Buffer.byteLength(a)}\r\n${a}\r\n`).join('')}`)
        .join('');
      socket.write(payload);
    });
    socket.on('data', (chunk) => {
      buffer += chunk.toString('utf8');
      parseNext();
    });
    socket.on('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

export async function probeRedisHealth(redisUrl?: string | null): Promise<RedisHealthSnapshot> {
  const rawUrl = (redisUrl ?? process.env.REDIS_URL ?? '').trim();
  if (!rawUrl) {
    return {
      configured: false,
      connected: false,
      stream_lag: null,
      quarantine_count: null,
      worker_heartbeat_age_sec: null,
    };
  }

  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname || '127.0.0.1';
    const port = Number(parsed.port || 6379);
    const cmds: string[][] = [];
    if (parsed.password) {
      cmds.push(['AUTH', decodeURIComponent(parsed.password)]);
    }
    const offset = cmds.length;
    cmds.push(
      ['PING'],
      ['XLEN', 'telemetry.normalized'],
      ['XLEN', 'cyberorbit:events:quarantine'],
      ['GET', 'cyberorbit:worker:latest:heartbeat']
    );

    const res = await sendRespCommands(host, port, cmds);
    const pingOk = res[offset] === 'PONG';
    const lag = typeof res[offset + 1] === 'number' ? Number(res[offset + 1]) : 0;
    const quarantine = typeof res[offset + 2] === 'number' ? Number(res[offset + 2]) : 0;
    const hbRaw = res[offset + 3];
    const hbTs = typeof hbRaw === 'string' && hbRaw ? Number(hbRaw) : NaN;
    const hbAge = Number.isFinite(hbTs) ? Math.max(0, Number((Date.now() / 1000 - hbTs).toFixed(1))) : null;

    return {
      configured: true,
      connected: pingOk,
      stream_lag: lag,
      quarantine_count: quarantine,
      worker_heartbeat_age_sec: hbAge,
    };
  } catch (err: any) {
    return {
      configured: true,
      connected: false,
      stream_lag: null,
      quarantine_count: null,
      worker_heartbeat_age_sec: null,
      error: err?.message || 'Redis unreachable',
    };
  }
}
