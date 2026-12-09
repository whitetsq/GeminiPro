import { spawn, type ChildProcess } from 'node:child_process';

export interface ActiveTunnel {
  provider: 'ngrok' | 'cloudflare';
  publicUrl: string;
  stop: () => void;
}

export function isBinaryAvailable(command: string): Promise<boolean> {
  return new Promise((resolve) => {
    const child = spawn(command, ['--version'], {
      stdio: 'ignore',
      shell: false,
    });
    child.on('error', () => resolve(false));
    child.on('close', (code) => resolve(code === 0));
  });
}

async function pollNgrokLocalApi(targetPort: number, timeoutMs = 15_000): Promise<string | null> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const res = await fetch('http://127.0.0.1:4040/api/tunnels');
      if (res.ok) {
        const data = (await res.json()) as {
          tunnels?: Array<{ public_url?: string; config?: { addr?: string } }>;
        };
        const match = (data.tunnels || []).find(
          (t) =>
            typeof t.public_url === 'string' &&
            t.public_url.startsWith('https://') &&
            (!t.config?.addr || t.config.addr.includes(String(targetPort)))
        );
        if (match?.public_url) {
          return match.public_url.replace(/\/+$/, '');
        }
      }
    } catch {
      // retry until timeout
    }
    await new Promise((r) => setTimeout(r, 400));
  }
  return null;
}

function startNgrokTunnel(port: number, staticDomain?: string): Promise<ActiveTunnel> {
  return new Promise((resolve, reject) => {
    const args = ['http', `http://127.0.0.1:${port}`, '--log=stdout', '--log-format=json'];
    if (staticDomain) {
      args.push(`--domain=${staticDomain}`);
    }

    console.log(
      staticDomain
        ? `[Tunnel] Starting ngrok HTTPS tunnel (static domain: ${staticDomain})...`
        : '[Tunnel] Starting ngrok HTTPS tunnel...'
    );

    const child: ChildProcess = spawn('ngrok', args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      shell: false,
    });

    let settled = false;
    let stderrBuf = '';

    const finish = (url: string) => {
      if (settled) return;
      settled = true;
      resolve({
        provider: 'ngrok',
        publicUrl: url.replace(/\/+$/, ''),
        stop: () => {
          try {
            child.kill('SIGTERM');
          } catch {
            // ignore
          }
        },
      });
    };

    const fail = (message: string) => {
      if (settled) return;
      settled = true;
      try {
        child.kill('SIGTERM');
      } catch {
        // ignore
      }
      reject(new Error(message));
    };

    child.on('error', (err) => {
      fail(`Failed to launch ngrok: ${err.message}`);
    });

    child.stdout?.on('data', (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      for (const line of text.split(/\r?\n/)) {
        if (!line.trim()) continue;
        try {
          const obj = JSON.parse(line) as { url?: string; err?: string; msg?: string };
          if (typeof obj.url === 'string' && obj.url.startsWith('https://')) {
            finish(obj.url);
            return;
          }
          if (obj.err && /ERR_NGROK_/i.test(obj.err)) {
            fail(`ngrok error: ${obj.err}`);
            return;
          }
        } catch {
          const m = line.match(/https:\/\/[a-z0-9.-]+\.ngrok[^\s"']*/i);
          if (m) {
            finish(m[0]);
            return;
          }
        }
      }
    });

    child.stderr?.on('data', (chunk: Buffer) => {
      stderrBuf += chunk.toString('utf8');
    });

    child.on('close', (code) => {
      if (!settled) {
        fail(`ngrok exited early (code ${code}): ${stderrBuf.trim().slice(0, 300)}`);
      }
    });

    // Fallback poll on ngrok local API
    pollNgrokLocalApi(port, 12_000)
      .then((url) => {
        if (url) finish(url);
      })
      .catch(() => {});

    const timer = setTimeout(() => {
      if (!settled) {
        fail('Timed out waiting for ngrok HTTPS tunnel URL.');
      }
    }, 18_000);
    timer.unref?.();
  });
}

function startCloudflareTunnel(port: number): Promise<ActiveTunnel> {
  return new Promise((resolve, reject) => {
    console.log('[Tunnel] Starting Cloudflare Quick Tunnel...');
    const child = spawn('cloudflared', ['tunnel', '--url', `http://127.0.0.1:${port}`], {
      stdio: ['ignore', 'pipe', 'pipe'],
      shell: false,
    });

    let settled = false;
    const handleOutput = (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      const m = text.match(/https:\/\/[a-z0-9-]+\.trycloudflare\.com/i);
      if (m && !settled) {
        settled = true;
        resolve({
          provider: 'cloudflare',
          publicUrl: m[0].replace(/\/+$/, ''),
          stop: () => {
            try {
              child.kill('SIGTERM');
            } catch {
              // ignore
            }
          },
        });
      }
    };

    child.on('error', (err) => {
      if (!settled) {
        settled = true;
        reject(new Error(`Failed to launch cloudflared: ${err.message}`));
      }
    });

    child.stdout?.on('data', handleOutput);
    child.stderr?.on('data', handleOutput);

    child.on('close', (code) => {
      if (!settled) {
        settled = true;
        reject(new Error(`cloudflared exited early (code ${code}).`));
      }
    });

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        try {
          child.kill('SIGTERM');
        } catch {
          // ignore
        }
        reject(new Error('Timed out waiting for Cloudflare Quick Tunnel URL.'));
      }
    }, 20_000);
    timer.unref?.();
  });
}

export async function startPublicTunnel(
  mode: 'auto' | 'ngrok' | 'cloudflare' | 'none',
  port: number,
  ngrokDomain?: string
): Promise<ActiveTunnel | null> {
  if (mode === 'none') return null;
  if (mode === 'ngrok') {
    return await startNgrokTunnel(port, ngrokDomain || undefined);
  }
  if (mode === 'cloudflare') {
    return await startCloudflareTunnel(port);
  }

  // auto mode: prefer ngrok if static domain is configured, otherwise cloudflared -> ngrok fallback
  if (ngrokDomain) {
    return await startNgrokTunnel(port, ngrokDomain);
  }
  const hasCloudflared = await isBinaryAvailable('cloudflared');
  if (hasCloudflared) {
    try {
      return await startCloudflareTunnel(port);
    } catch (err) {
      console.warn(`[Tunnel] cloudflared failed (${err instanceof Error ? err.message : String(err)}), falling back to ngrok...`);
    }
  }
  const hasNgrok = await isBinaryAvailable('ngrok');
  if (hasNgrok) {
    return await startNgrokTunnel(port, ngrokDomain || undefined);
  }
  console.warn('[Tunnel] Neither cloudflared nor ngrok was found on PATH. Running on localhost only.');
  return null;
}
