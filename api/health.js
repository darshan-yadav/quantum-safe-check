// Vercel function: liveness, plus whether this runtime's OpenSSL has ML-KEM.
const { assertSupported } = require('../lib/check');

module.exports = (req, res) => {
  res.setHeader('cache-control', 'no-store');
  try { assertSupported(); res.status(200).json({ ok: true, node: process.version, openssl: process.versions.openssl }); }
  catch (e) { res.status(503).json({ ok: false, node: process.version, openssl: process.versions.openssl, error: e.message }); }
};
