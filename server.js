// Web app: serves the page and a small JSON API that runs the TLS probe.
//
//   PORT           listen port (default 8787)
//   HOST           bind address (default 127.0.0.1; the Docker image sets 0.0.0.0)
//   ALLOW_PRIVATE  1 to allow targets that resolve to private addresses.
//                  Default: allowed on a loopback bind, blocked otherwise.
//   MAX_CONCURRENT checks running at once before the API answers 429 (default 10)
//   RATE_LIMIT     checks per minute per client address (default 10, 0 turns it off)
//   TRUST_PROXY    1 to take the client address from X-Forwarded-For. Set it only when a
//                  reverse proxy you control is in front; otherwise clients can spoof it.

const http = require('http');
const fs = require('fs');
const path = require('path');
const { check, parseTarget, assertSupported } = require('./lib/check');
const { createLimiter, limitFromEnv } = require('./lib/ratelimit');

const TYPES = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml',
  '.png': 'image/png', '.txt': 'text/plain; charset=utf-8', '.xml': 'application/xml; charset=utf-8',
};

function start({ port = Number(process.env.PORT) || 8787, host = process.env.HOST || '127.0.0.1' } = {}) {
  assertSupported();
  const loopback = host === '127.0.0.1' || host === 'localhost' || host === '::1';
  const allowPrivate = process.env.ALLOW_PRIVATE ? process.env.ALLOW_PRIVATE === '1' : loopback;
  const maxConcurrent = Number(process.env.MAX_CONCURRENT) || 10;
  const localHostHeaders = new Set([`localhost:${port}`, `127.0.0.1:${port}`, `[::1]:${port}`]);
  const publicDir = path.join(__dirname, 'public');
  // Serve the files in public/ by exact name, with or without ".html". No subdirectories.
  const staticFile = pathname => {
    const clean = pathname === '/' ? '/index.html' : pathname;
    if (!/^\/[a-z0-9._-]+$/i.test(clean)) return null;
    for (const name of [clean, clean + '.html']) {
      const f = path.join(publicDir, name);
      if (TYPES[path.extname(f)] && fs.existsSync(f)) return f;
    }
    return null;
  };
  const take = createLimiter({ limit: limitFromEnv(10) });
  const trustProxy = process.env.TRUST_PROXY === '1';
  const clientIp = req => (trustProxy && String(req.headers['x-forwarded-for'] || '').split(',')[0].trim()) || req.socket.remoteAddress || 'unknown';
  let running = 0;

  const json = (res, status, body) => {
    res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' });
    res.end(JSON.stringify(body));
  };

  const server = http.createServer(async (req, res) => {
    // On a loopback bind, reject DNS rebinding by pinning the Host header.
    if (loopback && !localHostHeaders.has(req.headers.host)) return json(res, 403, { error: 'forbidden' });
    if (req.method !== 'GET' && req.method !== 'HEAD') return json(res, 405, { error: 'method not allowed' });
    const url = new URL(req.url, 'http://localhost');

    const file = staticFile(url.pathname);
    if (file) {
      res.writeHead(200, {
        'content-type': TYPES[path.extname(file)], 'cache-control': 'no-cache', 'x-content-type-options': 'nosniff',
        'x-frame-options': 'DENY', 'referrer-policy': 'strict-origin-when-cross-origin',
        'content-security-policy': "default-src 'none'; style-src 'self' 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'",
      });
      return req.method === 'HEAD' ? res.end() : fs.createReadStream(file).pipe(res);
    }
    if (url.pathname === '/api/health') return json(res, 200, { ok: true, openssl: process.versions.openssl });
    if (url.pathname === '/api/check') {
      // Browsers send Sec-Fetch-Site; other sites must not drive this API from a visitor's browser.
      const site = req.headers['sec-fetch-site'];
      if (site && site !== 'same-origin' && site !== 'none') return json(res, 403, { error: 'forbidden' });
      const target = parseTarget(url.searchParams.get('host'));
      const p = Number(url.searchParams.get('port') || (target && target.port));
      if (!target || !target.host.includes('.') || !Number.isInteger(p) || p < 1 || p > 65535) return json(res, 400, { error: 'invalid host or port' });
      const connect = (url.searchParams.get('connect') || '').trim().toLowerCase() || null;
      if (connect && !require('net').isIP(connect) && !parseTarget(connect)) return json(res, 400, { error: 'invalid connect address' });
      const rate = take(clientIp(req));
      if (!rate.ok) {
        res.setHeader('retry-after', String(rate.retryAfter));
        return json(res, 429, { error: `Too many checks. Try again in ${rate.retryAfter} seconds.` });
      }
      if (running >= maxConcurrent) return json(res, 429, { error: 'busy, try again shortly' });
      running++;
      try { return json(res, 200, await check(target.host, p, { allowPrivate, connect })); }
      catch (e) { return json(res, 500, { error: e.message }); }
      finally { running--; }
    }
    json(res, 404, { error: 'not found' });
  });

  server.listen(port, host, () => {
    console.log(`Quantum-Safe Check listening on http://${host}:${port} (OpenSSL ${process.versions.openssl}, private targets ${allowPrivate ? 'allowed' : 'blocked'})`);
  });
  for (const sig of ['SIGINT', 'SIGTERM']) process.on(sig, () => server.close(() => process.exit(0)));
  return server;
}

module.exports = { start };
if (require.main === module) {
  try { start(); } catch (e) { console.error(e.message); process.exit(2); }
}
