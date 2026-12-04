#!/usr/bin/env node
// Command line entry point: check hosts (for CI) or start the web app.

const { check, parseTarget, assertSupported } = require('./lib/check');

const HELP = `quantum-safe-check: test whether a TLS endpoint uses post-quantum (ML-KEM) key exchange

Usage:
  quantum-safe-check [check] <host[:port] | url>... [options]
  quantum-safe-check serve [--port 8787] [--host 127.0.0.1]

Options:
  --json           Print results as a JSON array
  --strict         Also fail when ML-KEM is supported but the server prefers a classical group
  --fail-on-p256-ca  Also fail when the certificate chain contains an ECDSA P-256 CA key,
                   which Chrome intends to distrust from 2027-03-15
  --connect <addr> Connect to this host or IP but keep the target as SNI.
                   Tests an origin server that sits behind a CDN.
  --timeout <ms>   Per-handshake timeout (default 8000)
  --quiet          Print failures only
  -h, --help       Show this help

Exit codes:
  0  every target is quantum-safe
  1  at least one target is not quantum-safe
  2  a target was unreachable or inconclusive, or the arguments were invalid`;

const LABEL = {
  'quantum-safe': 'PASS', 'pq-not-preferred': 'WARN', 'not-quantum-safe': 'FAIL',
  inconclusive: 'UNKNOWN', unreachable: 'ERROR', blocked: 'ERROR',
};

function summary(r) {
  if (!r.reachable) return r.error;
  return verdictText(r) + notes(r);
}

function notes(r) {
  const n = [];
  const p = r.infrastructure && r.infrastructure.provider;
  if (r.connect) n.push(`connected to ${r.connect}`);
  else if (p) n.push(`${p.kind}: ${p.name}`);
  if (r.addresses && r.addresses.mixed) n.push('addresses disagree on ML-KEM');
  const ca = r.certificate && r.certificate.p256Ca;
  if (ca && ca.affected) n.push(`P-256 CA in chain (${ca.cas.join(', ')}): Chrome distrust planned ${ca.deadline}`);
  return n.length ? ` [${n.join('; ')}]` : '';
}

function verdictText(r) {
  const kx = r.keyExchange;
  if (kx.supported.length) return `${r.protocol}, accepts ${kx.supported.join(', ')}` + (kx.prefersPQ ? '' : `, but prefers ${kx.defaultChoice}`);
  if (kx.inconclusive) return `${r.protocol}, probes failed before the server answered`;
  return r.protocol === 'TLSv1.3' ? `TLSv1.3, refuses ML-KEM, uses ${kx.defaultChoice}` : `${r.protocol} only, ML-KEM needs TLS 1.3`;
}

async function main(argv) {
  const args = argv.slice();
  const opts = { json: false, strict: false, quiet: false, timeout: 8000, connect: null, p256: false };
  const targets = [];
  let command = 'check', port, host;

  if (args[0] === 'serve' || args[0] === 'check') command = args.shift();
  while (args.length) {
    const a = args.shift();
    if (a === '-h' || a === '--help') { console.log(HELP); return 0; }
    else if (a === '--json') opts.json = true;
    else if (a === '--strict') opts.strict = true;
    else if (a === '--fail-on-p256-ca') opts.p256 = true;
    else if (a === '--quiet') opts.quiet = true;
    else if (a === '--timeout') opts.timeout = Number(args.shift());
    else if (a === '--connect') opts.connect = args.shift();
    else if (a === '--port') port = Number(args.shift());
    else if (a === '--host') host = args.shift();
    else if (a.startsWith('-')) { console.error(`Unknown option ${a}\n\n${HELP}`); return 2; }
    else targets.push(a);
  }

  if (command === 'serve') {
    require('./server').start({ ...(port && { port }), ...(host && { host }) });
    return null; // keep running
  }

  assertSupported();
  if (!targets.length) { console.error(HELP); return 2; }
  if (!Number.isFinite(opts.timeout) || opts.timeout <= 0) { console.error('--timeout needs a positive number of milliseconds'); return 2; }

  const results = await Promise.all(targets.map(async t => {
    const p = parseTarget(t);
    if (!p) return { host: t, verdict: 'unreachable', reachable: false, error: 'not a valid hostname or URL' };
    return check(p.host, p.port, { timeout: opts.timeout, connect: opts.connect });
  }));

  let code = 0;
  for (const r of results) {
    const failed = r.verdict === 'not-quantum-safe' || (opts.strict && r.verdict === 'pq-not-preferred')
      || Boolean(opts.p256 && r.certificate && r.certificate.p256Ca.affected);
    const errored = ['inconclusive', 'unreachable', 'blocked'].includes(r.verdict);
    if (failed && code === 0) code = 1;
    if (errored) code = 2;
    r.passed = !failed && !errored;
  }

  if (opts.json) {
    console.log(JSON.stringify(results, null, 2));
  } else {
    const width = Math.max(...results.map(r => (r.host + (r.port && r.port !== 443 ? ':' + r.port : '')).length));
    for (const r of results) {
      if (opts.quiet && r.passed) continue;
      const name = r.host + (r.port && r.port !== 443 ? ':' + r.port : '');
      console.log(`${LABEL[r.verdict].padEnd(7)} ${name.padEnd(width)}  ${summary(r)}`);
      // Surface failures as annotations on GitHub Actions runs.
      if (process.env.GITHUB_ACTIONS && !r.passed) console.log(`::error title=Quantum-safe check::${name}: ${summary(r)}`);
    }
  }
  return code;
}

main(process.argv.slice(2)).then(
  code => { if (code !== null) process.exitCode = code; },
  e => { console.error(e.message); process.exitCode = 2; },
);
