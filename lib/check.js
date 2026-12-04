// TLS probe shared by the web server and the CLI. No dependencies.
// Needs a Node build linked against OpenSSL 3.5 or newer (ML-KEM support).

const tls = require('tls');
const net = require('net');
const https = require('https');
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

// Walk the certificate chain the server presented (plus the root when the local trust store has it)
// and describe each key. p256 marks an ECDSA P-256 key: Chrome intends to stop trusting CA keys of
// that type from 2027-03-15. https://blog.google/security/keeping-https-connections-safe-in-chrome/
function describeChain(leaf) {
  const out = [];
  const seen = new Set();
  for (let x = leaf; x && !seen.has(x.fingerprint256) && out.length < 10; x = x.issuerCertificate) {
    seen.add(x.fingerprint256);
    const d = x.publicKey.asymmetricKeyDetails || {};
    const name = (x.subject.match(/^CN=(.*)$/m) || x.subject.match(/^O=(.*)$/m) || [null, x.subject.replace(/\n/g, ', ')])[1];
    const keyType = x.publicKey.asymmetricKeyType;
    out.push({
      subject: name,
      role: out.length === 0 ? 'leaf' : x.subject === x.issuer ? 'root' : 'intermediate',
      keyType,
      keyDetail: d.namedCurve || (d.modulusLength ? d.modulusLength + ' bit' : ''),
      signatureAlgorithm: x.signatureAlgorithm || x.signatureAlgorithmOid || null,
      p256: keyType === 'ec' && d.namedCurve === 'prime256v1',
    });
  }
  return out;
}

function handshake(address, host, port, group, timeout, extra = {}) {
  return new Promise(resolve => {
    const opts = { host: address, port, servername: host, rejectUnauthorized: false, timeout, ...extra };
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
        chain: group || !cert ? [] : describeChain(cert),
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

// ---- What sits in front of the site ----------------------------------------
// Each entry: id, display name, kind, and a test against response headers (h) and one CNAME (c).
const PROVIDERS = [
  ['cloudflare', 'Cloudflare', 'CDN', (h, c) => h['cf-ray'] || /cloudflare/i.test(h.server) || /cloudflare\.net$/.test(c)],
  ['cloudfront', 'Amazon CloudFront', 'CDN', (h, c) => h['x-amz-cf-id'] || /cloudfront/i.test(h.via) || /cloudfront\.net$/.test(c)],
  ['aws-elb', 'AWS Elastic Load Balancing', 'load balancer', (h, c) => /^awselb/i.test(h.server) || /elb\.amazonaws\.com$/.test(c)],
  ['akamai', 'Akamai', 'CDN', (h, c) => /akamai/i.test(h.server) || Object.keys(h).some(k => k.startsWith('x-akamai')) || /(edgekey|edgesuite|akamaiedge|akamai)\.net$/.test(c)],
  ['fastly', 'Fastly', 'CDN', (h, c) => h['x-fastly-request-id'] || /^cache-/.test(h['x-served-by']) || /fastly\.net$/.test(c)],
  ['azure-front-door', 'Azure Front Door', 'CDN', (h, c) => h['x-azure-ref'] || /(azurefd|azureedge)\.net$/.test(c)],
  ['azure-app-service', 'Azure App Service', 'hosting platform', (h, c) => /azurewebsites\.net$/.test(c)],
  ['google', 'Google front end', 'load balancer', (h, c) => /^(gws|esf|gse|google frontend|sffe)$/i.test(h.server) || /\bgoogle\b/i.test(h.via) || /(googlehosted|googleusercontent)\.com$/.test(c)],
  ['vercel', 'Vercel', 'hosting platform', h => h['x-vercel-id'] || /^vercel$/i.test(h.server)],
  ['netlify', 'Netlify', 'hosting platform', h => h['x-nf-request-id'] || /^netlify/i.test(h.server)],
  ['github-pages', 'GitHub Pages', 'hosting platform', (h, c) => /github\.io$/.test(c)],
  ['fly', 'Fly.io', 'hosting platform', h => h['fly-request-id'] || /^fly\//i.test(h.server)],
  ['heroku', 'Heroku', 'hosting platform', (h, c) => /vegur|heroku/i.test(h.via) || /heroku(dns|app)\.com$/.test(c)],
  ['imperva', 'Imperva', 'WAF', (h, c) => h['x-iinfo'] || /imperva|incapsula/i.test(h['x-cdn']) || /incapdns\.net$/.test(c)],
  ['sucuri', 'Sucuri', 'WAF', h => h['x-sucuri-id']],
  ['f5', 'F5 BIG-IP', 'load balancer', h => /big-?ip/i.test(h.server) || /BIGipServer/i.test(h['set-cookie'])],
];
const SOFTWARE = [
  ['nginx', /nginx|openresty|tengine/i], ['apache', /apache(?!-coyote)/i], ['iis', /microsoft-iis|microsoft-httpapi|kestrel/i],
  ['java', /coyote|tomcat|jetty|jboss|wildfly|weblogic|websphere|undertow/i], ['go', /caddy|traefik/i],
  ['haproxy', /haproxy/i], ['envoy', /envoy|istio/i], ['litespeed', /litespeed/i],
];

async function cnameChain(host) {
  const chain = [];
  let name = host;
  for (let i = 0; i < 6; i++) {
    try { const [next] = await dns.resolveCname(name); if (!next) break; chain.push(next.toLowerCase()); name = next; }
    catch { break; }
  }
  return chain;
}

function headRequest(address, host, port, timeout) {
  return new Promise(resolve => {
    const req = https.request({
      host: address, port, servername: host, method: 'HEAD', path: '/', rejectUnauthorized: false, timeout,
      headers: { host: port === 443 ? host : `${host}:${port}`, 'user-agent': 'quantum-safe-check', accept: '*/*' }, agent: false,
    }, res => { res.resume(); resolve(res.headers); });
    req.on('timeout', () => req.destroy());
    req.on('error', () => resolve({}));
    req.end();
  });
}

function classifyInfra(rawHeaders, cnames) {
  const h = {};
  for (const [k, v] of Object.entries(rawHeaders)) h[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
  const names = cnames.length ? cnames : [''];
  const hit = PROVIDERS.find(([, , , test]) => names.some(c => { try { return Boolean(test(h, c)); } catch { return false; } }));
  const software = SOFTWARE.find(([, re]) => re.test(h.server || '') || re.test(h['x-powered-by'] || ''));
  const evidence = [];
  if (h.server) evidence.push('Server: ' + h.server.slice(0, 60));
  if (h.via) evidence.push('Via: ' + h.via.slice(0, 60));
  if (cnames.length) evidence.push('CNAME: ' + cnames[cnames.length - 1]);
  return {
    provider: hit ? { id: hit[0], name: hit[1], kind: hit[2] } : null,
    software: software ? software[0] : null,
    server: h.server ? h.server.slice(0, 80) : null,
    http3: /\bh3\b/.test(h['alt-svc'] || ''),
    cnames,
    evidence,
  };
}

// verdict: quantum-safe | pq-not-preferred | not-quantum-safe | inconclusive | unreachable | blocked
//
// options.connect: open the TCP connection to this host or IP instead of `host`, while still
// sending `host` as SNI. Use it to test an origin server that sits behind a CDN.
async function check(host, port = 443, { timeout = 8000, allowPrivate = true, connect = null } = {}) {
  const fail = (verdict, error) => ({ host, port, ...(connect && { connect }), verdict, reachable: false, error });

  let addrs;
  try { addrs = net.isIP(connect || '') ? [{ address: connect, family: net.isIP(connect) }] : await dns.lookup(connect || host, { all: true }); }
  catch (e) { return fail('unreachable', e.code || e.message); }
  if (!allowPrivate && addrs.some(a => isPrivate(a.address, a.family))) return fail('blocked', 'resolves to a private or reserved address');

  // Use the first address that answers (IPv6 is often unroutable in containers),
  // then pin every later handshake to that vetted address.
  let address, baseline;
  const candidates = addrs.slice(0, 4);
  for (const a of [...candidates, ...candidates]) { // second pass rides out a transient reset
    address = a.address;
    baseline = await handshake(address, host, port, null, timeout);
    if (baseline.ok) break;
  }
  if (!baseline.ok) return fail('unreachable', baseline.error);
  const tls13 = baseline.protocol === 'TLSv1.3';

  // ML-KEM groups exist only in TLS 1.3. A server that negotiates anything older cannot support them.
  const [probes, tls12, headers, cnames] = await Promise.all([
    tls13 ? Promise.all(PQ_GROUPS.map(g => handshake(address, host, port, g.name, timeout))) : PQ_GROUPS.map(() => ({ ok: false, refused: true })),
    tls13 ? handshake(address, host, port, null, timeout, { maxVersion: 'TLSv1.2' }) : baseline,
    headRequest(address, host, port, timeout),
    cnameChain(host),
  ]);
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
  const prefersPQ = tls13 && supported.length > 0 && (!baseline.negotiatedGroup || /mlkem/i.test(baseline.negotiatedGroup));

  // Other addresses behind the same name can run a different configuration. Sample them.
  const others = addrs.filter(a => a.address !== address).slice(0, 5);
  const sampleGroup = supported[0] || 'X25519MLKEM768';
  const sampled = tls13 ? await Promise.all(others.map(async a => {
    const r = await handshake(a.address, host, port, sampleGroup, timeout);
    return { address: a.address, result: r.ok ? 'accepted' : r.refused ? 'refused' : 'error: ' + r.error };
  })) : [];
  const tested = [{ address, result: supported.length ? 'accepted' : inconclusive ? 'error' : 'refused' }, ...sampled];
  const answers = new Set(tested.map(a => a.result).filter(r => r === 'accepted' || r === 'refused'));
  const c = baseline.cert || {};
  const chain = baseline.chain || [];
  const p256Cas = chain.filter(x => x.role !== 'leaf' && x.p256);

  return {
    host, port, ...(connect && { connect }), address, reachable: true,
    verdict: supported.length ? (prefersPQ ? 'quantum-safe' : 'pq-not-preferred') : inconclusive ? 'inconclusive' : 'not-quantum-safe',
    protocol: baseline.protocol,
    cipher: baseline.cipher,
    keyExchange: {
      quantumSafe: supported.length > 0,
      inconclusive,
      supported,
      // What the server picks when offered OpenSSL's default list (PQ hybrid plus classical).
      defaultChoice: baseline.negotiatedGroup || (tls13 ? 'post-quantum group' : 'unknown'),
      prefersPQ,
      groups,
    },
    // Older protocol versions cannot carry ML-KEM, so clients that negotiate them stay classical.
    legacy: { tls12Accepted: tls12.ok, tls12Cipher: tls12.ok ? tls12.cipher : null },
    // mixed: some addresses accept ML-KEM and others refuse it.
    addresses: { resolved: addrs.length, tested, mixed: answers.size > 1 },
    infrastructure: classifyInfra(headers, cnames),
    certificate: {
      ...c,
      quantumSafe: isPQSignature(c.signatureAlgorithm) || isPQSignature(c.keyType),
      trusted: baseline.trusted,
      trustError: baseline.trustError,
      chain,
      // Chrome intends to distrust ECDSA P-256 CA keys from this date. The leaf key is not what triggers it.
      p256Ca: {
        affected: p256Cas.length > 0,
        cas: p256Cas.map(x => x.subject),
        leafP256: Boolean(chain[0] && chain[0].p256),
        rootSeen: chain.some(x => x.role === 'root'),
        deadline: '2027-03-15',
      },
    },
  };
}

module.exports = { check, parseTarget, assertSupported, isPrivate, classifyInfra, PQ_GROUPS };
