import express, { Request, Response, NextFunction } from 'express';
import cors from 'cors';
import jwt from 'jsonwebtoken';
import { createProxyMiddleware } from 'http-proxy-middleware';
import { config } from './config';
import { redis } from './redis';

const app = express();

app.set('trust proxy', true);
app.use(cors({ origin: true, credentials: true }));

app.get('/health', (_req, res) => {
  res.json({ status: 'ok', service: 'gateway', time: new Date().toISOString() });
});

const MAX_BODY = 1_000_000;

const PUBLIC_PATHS = [
  '/auth/register',
  '/auth/prelogin',
  '/auth/login',
  '/auth/mfa',
  '/auth/mfa/enroll',
  '/auth/mfa/confirm',
  '/auth/refresh',
  '/auth/logout',
  '/auth/config',
  '/auth/oidc/login',
  '/auth/oidc/callback',
  '/auth/oidc/setup',
];

const PROTECTED_PATHS = [
  '/auth/me',
  '/auth/mfa/disable',
  '/secrets',
  '/users',
  '/admin',
  '/honeypot',
];

const HONEYPOT_PATHS = ['/honeypot'];

const LOGIN_BUCKET_PATHS = ['/auth/login', '/auth/mfa'];

const SQLI_PATTERNS = [
  /(\bunion\b\s+(all\s+)?\bselect\b)/i,
  /\b(drop|truncate|alter)\s+table\b/i,
  /\b(delete|insert|update)\s+from\b/i,
  /\bor\b\s+\d+\s*=\s*\d+/i,
  /'\s*\bor\b\s*'\s*=\s*'/i,
  /'\s*\band\b\s*'\s*=\s*'/i,
  /'[^']*'\s*=\s*'[^']*'/i,
  /'\s*(or|and)\b\s+'[^']*'/i,
  /;\s*--/i,
  /\/\*\s*(union|select)\b/i,
];

function clientIp(req: Request): string {
  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.length > 0) {
    const first = (xff.split(',')[0] ?? '').trim();
    if (first) return first;
  }
  return req.socket.remoteAddress ?? 'unknown';
}

function cookieValue(req: Request, name: string): string | undefined {
  const header = req.headers.cookie;
  if (!header) return undefined;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    if (part.slice(0, idx).trim() === name) {
      try {
        return decodeURIComponent(part.slice(idx + 1).trim());
      } catch {
        return part.slice(idx + 1).trim();
      }
    }
  }
  return undefined;
}

const pathKey = (p: string) => p.split('?')[0] ?? '';

const WINDOW_INCR = `
local c = redis.call('INCR', KEYS[1])
if c == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return c
`;

async function windowCount(key: string, windowSec: number): Promise<number> {
  return redis.eval(WINDOW_INCR, 1, key, String(windowSec)) as Promise<number>;
}

async function blockIp(ip: string, reason: string): Promise<void> {
  await redis.set(`blk:${ip}`, reason, 'EX', config.blockMinutes * 60);
  console.warn(`[gateway] blocked ${ip} (${reason}) for ${config.blockMinutes}m`);
}

function captureBody(req: Request, _res: Response, next: NextFunction): void {
  const ct = req.headers['content-type'] ?? '';
  const hasBody = req.method === 'POST' || req.method === 'PUT' || req.method === 'PATCH';
  if (!hasBody || !ct.includes('application/json')) {
    next();
    return;
  }
  const chunks: Buffer[] = [];
  let size = 0;
  req.on('data', (c: Buffer) => {
    chunks.push(c);
    size += c.length;
    if (size > MAX_BODY) req.destroy();
  });
  req.on('end', () => {
    (req as Request & { bodyBuffer?: Buffer }).bodyBuffer = Buffer.concat(chunks);
    next();
  });
}

function isSqlInjectionPayload(text: string): boolean {
  return SQLI_PATTERNS.some((re) => re.test(text));
}

function firewall(req: Request, res: Response, next: NextFunction): void {
  const ip = clientIp(req);
  const path = pathKey(req.path);

  redis
    .get(`blk:${ip}`)
    .then((reason) => {
      if (reason) {
        res.status(403).json({ error: 'ip_blocked', reason, untilMin: config.blockMinutes });
        return;
      }

      const isHoneypot = HONEYPOT_PATHS.some((p) => path.startsWith(p));
      if (!isHoneypot) {
        let decodedUrl: string;
        try {
          decodedUrl = decodeURIComponent(req.originalUrl ?? req.url);
        } catch {
          decodedUrl = req.originalUrl ?? req.url;
        }
        const body = ((req as Request & { bodyBuffer?: Buffer }).bodyBuffer ?? Buffer.alloc(0)).toString('utf8');
        if (isSqlInjectionPayload(`${decodedUrl}\n${body}`)) {
          void blockIp(ip, 'suspicious_request_payload');
          res.status(403).json({ error: 'suspicious_request' });
          return;
        }
      }

      const isProtected = PROTECTED_PATHS.some((p) => path.startsWith(p));
      if (isProtected) {
        const token = cookieValue(req, 'access_token');
        if (token) {
          try {
            jwt.verify(token, config.jwtSecret, { algorithms: ['HS256'] });
          } catch {
            void windowCount(`sus:${ip}`, config.failureWindowSec).then((n) => {
              if (n >= config.maxSuspicious) void blockIp(ip, 'expired_token_attempts');
            });
            res.status(401).json({ error: 'invalid_session' });
            return;
          }
        }
      }

      const isLogin = LOGIN_BUCKET_PATHS.includes(path);
      const key = isLogin ? `rl:login:${ip}` : `rl:gen:${ip}`;
      const limit = isLogin ? config.loginRateLimit : config.generalRateLimit;
      windowCount(key, 60)
        .then((count) => {
          if (count > limit) {
            res.setHeader('Retry-After', '60');
            res.status(429).json({ error: 'rate_limited', retryAfterSec: 60 });
            return;
          }
          next();
        })
        .catch((err) => {
          console.error('[gateway] rate limit error:', err.message);
          next();
        });
    })
    .catch((err) => {
      console.error('[gateway] block check error:', err.message);
      next();
    });
}

const proxy = createProxyMiddleware({
  target: config.backendUrl,
  changeOrigin: true,
  pathRewrite: { '^/api': '' },
  on: {
    proxyReq: (proxyReq, req) => {
      const buf = (req as Request & { bodyBuffer?: Buffer }).bodyBuffer;
      if (buf && buf.length > 0) {
        proxyReq.write(buf);
        proxyReq.end();
      }
    },
    proxyRes: (_proxyRes, req) => {
      const path = pathKey(req.url ?? '');
      if (LOGIN_BUCKET_PATHS.includes(path) && _proxyRes.statusCode === 401) {
        const ip = clientIp(req as Request);
        void windowCount(`fail:${ip}`, config.failureWindowSec).then((n) => {
          if (n >= config.maxFailedLogins) void blockIp(ip, 'too_many_failed_logins');
        });
      }
    },
    error: (err, _req, res) => {
      console.error('[gateway] proxy error:', err.message);
      if (res && 'headersSent' in res && !res.headersSent) {
        (res as Response).status(502).json({ error: 'bad_gateway' });
      }
    },
  },
});

app.use('/api', captureBody);
app.use('/api', firewall);
app.use('/api', proxy);

app.listen(config.port, () => {
  console.log(`[gateway] listening on :${config.port} -> ${config.backendUrl}`);
});
