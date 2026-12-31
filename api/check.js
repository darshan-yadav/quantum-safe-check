// Vercel function: the same probe as server.js exposes at /api/check.
// Hosted publicly, so targets that resolve to private or reserved addresses are always refused.

const net = require('net');
const { check, parseTarget } = require('../lib/check');

module.exports = async (req, res) => {
  res.setHeader('cache-control', 'no-store');
  res.setHeader('x-content-type-options', 'nosniff');
  if (req.method !== 'GET') return res.status(405).json({ error: 'method not allowed' });

  // Browsers send Sec-Fetch-Site; other sites must not drive this API from a visitor's browser.
  const site = req.headers['sec-fetch-site'];
  if (site && site !== 'same-origin' && site !== 'none') return res.status(403).json({ error: 'forbidden' });

  const one = v => String(Array.isArray(v) ? v[0] : v || '').trim();
  const target = parseTarget(one(req.query.host));
  const port = Number(one(req.query.port) || (target && target.port));
  if (!target || !target.host.includes('.') || !Number.isInteger(port) || port < 1 || port > 65535) {
    return res.status(400).json({ error: 'invalid host or port' });
  }
  const connect = one(req.query.connect).toLowerCase() || null;
  if (connect && !net.isIP(connect) && !parseTarget(connect)) return res.status(400).json({ error: 'invalid connect address' });

  try { res.status(200).json(await check(target.host, port, { allowPrivate: false, connect, timeout: 6000 })); }
  catch (e) { res.status(500).json({ error: e.message }); }
};
