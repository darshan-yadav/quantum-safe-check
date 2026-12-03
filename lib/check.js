// TLS probe shared by the web server and the CLI. No dependencies.
// Needs a Node build linked against OpenSSL 3.5 or newer (ML-KEM support).

const tls = require('tls');
const net = require('net');
const dns = require('dns').promises;

// Post-quantum key exchange groups to probe, one handshake each.
const PQ_GROUPS = [
  { name: 'X25519MLKEM768', kind: 'hybrid' },
  { name: 'SecP256r1MLKEM768', kind: 'hybrid' },
  { name: 'SecP384r1MLKEM1024', kind: 'hybrid' },
  { name: 'MLKEM768', kind: 'pure' },
  { name: 'MLKEM1024', kind: 'pure' },
];

const HOST_RE = /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i;

const privateRanges = new net.BlockList();
for (const [addr, bits] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3]]) privateRanges.addSubnet(addr, bits, 'ipv4');
for (const [addr, bits] of [['::', 127], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8]]) privateRanges.addSubnet(addr, bits, 'ipv6');

function isPrivate(address, family) {
  if (family === 6 && address.toLowerCase().startsWith('::ffff:')) return isPrivate(address.slice(7), 4);
  return privateRanges.check(address, family === 6 ? 'ipv6' : 'ipv4');
}

// Throws if this OpenSSL has no ML-KEM.
function assertSupported() {
  try { tls.createSecureContext({ ecdhCurve: 'X25519MLKEM768' }); }
  catch { throw new Error(`This Node build uses OpenSSL ${process.versions.openssl}, which has no ML-KEM support. OpenSSL 3.5 or newer is required.`); }
}

// Accepts "example.com", "example.com:8443" or a full URL. Returns { host, port } or null.
function parseTarget(input) {
  let s = String(input || '').trim();
  if (!s) return null;
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = 'https://' + s;
  try {
    const u = new URL(s);
    const host = u.hostname.toLowerCase();
    const port = u.port ? Number(u.port) : 443;
    if (!HOST_RE.test(host) || net.isIP(host)) return null;
    return { host, port };
  } catch { return null; }
}

function handshake(address, host, port, group, timeout) {
  return new Promise(resolve => {
    const opts = { host: address, port, servername: host, rejectUnauthorized: false, timeout };
    if (group) { opts.ecdhCurve = group; opts.minVersion = 'TLSv1.3'; }
    let done = false;
    const finish = r => { if (!done) { done = true; socket.destroy(); resolve(r); } };
    const socket = tls.connect(opts, () => {
      const cert = socket.getPeerX509Certificate();
      const eph = socket.getEphemeralKeyInfo() || {};
      const hostError = cert ? tls.checkServerIdentity(host, socket.getPeerCertificate()) : null;
      const trusted = socket.authorized && !hostError;
      finish({
        ok: true,
        protocol: socket.getProtocol(),
        cipher: socket.getCipher().name,
        negotiatedGroup: eph.name || null, // some OpenSSL versions leave this empty for KEM groups
        trusted,
        trustError: trusted ? null : String(socket.authorizationError || (hostError && hostError.code) || 'untrusted'),
        cert: cert && {
          subject: cert.subject.replace(/\n/g, ', '),
          issuer: cert.issuer.replace(/\n/g, ', '),
          validTo: cert.validTo,
          signatureAlgorithm: cert.signatureAlgorithm || cert.signatureAlgorithmOid || null,
          keyType: cert.publicKey.asymmetricKeyType,
          keyDetail: (d => d.namedCurve || (d.modulusLength ? d.modulusLength + ' bit' : ''))(cert.publicKey.asymmetricKeyDetails || {}),
        },
      });
    });
    socket.on('timeout', () => finish({ ok: false, refused: false, error: 'timeout' }));
    socket.on('error', e => finish({
      ok: false,
      // A handshake_failure or similar alert means the server understood us and said no.
      refused: /ALERT_(HANDSHAKE_FAILURE|PROTOCOL_VERSION|INSUFFICIENT_SECURITY|ILLEGAL_PARAMETER)/.test(e.code || ''),
      error: e.code || e.message,
    }));
  });
}

const isPQSignature = s => /ml-?dsa|slh-?dsa|dilithium|sphincs|falcon|fn-?dsa/i.test(s || '');

// verdict: quantum-safe | pq-not-preferred | not-quantum-safe | inconclusive | unreachable | blocked
async function check(host, port = 443, { timeout = 8000, allowPrivate = true } = {}) {
  let addrs;
  try { addrs = await dns.lookup(host, { all: true }); }
  catch (e) { return { host, port, verdict: 'unreachable', reachable: false, error: e.code || e.message }; }
  if (!allowPrivate && addrs.some(a => isPrivate(a.address, a.family))) {
    return { host, port, verdict: 'blocked', reachable: false, error: 'resolves to a private or reserved address' };
  }
  // Use the first address that answers (IPv6 is often unroutable in containers),
  // then pin every later handshake to that vetted address.
  let address, baseline;
  const candidates = addrs.slice(0, 4);
  for (const a of [...candidates, ...candidates]) { // second pass rides out a transient reset
    address = a.address;
    baseline = await handshake(address, host, port, null, timeout);
    if (baseline.ok) break;
  }
  if (!baseline.ok) return { host, port, verdict: 'unreachable', reachable: false, error: baseline.error };

  // ML-KEM groups exist only in TLS 1.3. A server that negotiates anything older cannot support them.
  const probes = baseline.protocol === 'TLSv1.3'
    ? await Promise.all(PQ_GROUPS.map(g => handshake(address, host, port, g.name, timeout)))
    : PQ_GROUPS.map(() => ({ ok: false, refused: true }));
  // A reset or timeout is not an answer. Retry those once, one at a time.
  for (let i = 0; i < probes.length; i++) {
    if (!probes[i].ok && !probes[i].refused) probes[i] = await handshake(address, host, port, PQ_GROUPS[i].name, timeout);
  }
  const groups = PQ_GROUPS.map((g, i) => ({
    ...g,
    supported: probes[i].ok,
    result: probes[i].ok ? 'accepted' : probes[i].refused ? 'refused' : 'error: ' + probes[i].error,
  }));
  const supported = groups.filter(g => g.supported).map(g => g.name);
  const inconclusive = supported.length === 0 && groups.some(g => g.result.startsWith('error'));
  const prefersPQ = baseline.protocol === 'TLSv1.3' && supported.length > 0
    && (!baseline.negotiatedGroup || /mlkem/i.test(baseline.negotiatedGroup));
  const c = baseline.cert || {};

  return {
    host, port, address, reachable: true,
    verdict: supported.length ? (prefersPQ ? 'quantum-safe' : 'pq-not-preferred') : inconclusive ? 'inconclusive' : 'not-quantum-safe',
    protocol: baseline.protocol,
    cipher: baseline.cipher,
    keyExchange: {
      quantumSafe: supported.length > 0,
      inconclusive,
      supported,
      // What the server picks when offered OpenSSL's default list (PQ hybrid plus classical).
      defaultChoice: baseline.negotiatedGroup || (baseline.protocol === 'TLSv1.3' ? 'post-quantum group' : 'unknown'),
      prefersPQ,
      groups,
    },
    certificate: {
      ...c,
      quantumSafe: isPQSignature(c.signatureAlgorithm) || isPQSignature(c.keyType),
      trusted: baseline.trusted,
      trustError: baseline.trustError,
    },
  };
}

module.exports = { check, parseTarget, assertSupported, PQ_GROUPS };
