const test = require('node:test');
const assert = require('node:assert/strict');
const { parseTarget, isPrivate, check } = require('../lib/check');

test('parseTarget accepts hostnames, host:port and URLs', () => {
  assert.deepEqual(parseTarget('example.com'), { host: 'example.com', port: 443 });
  assert.deepEqual(parseTarget('Example.COM:8443'), { host: 'example.com', port: 8443 });
  assert.deepEqual(parseTarget('https://www.example.com/a/b?c=d'), { host: 'www.example.com', port: 443 });
  assert.deepEqual(parseTarget('  internal-host  '), { host: 'internal-host', port: 443 });
});

test('parseTarget rejects IP literals and junk', () => {
  for (const bad of ['', '   ', '127.0.0.1', 'https://10.0.0.1/', '[::1]', 'not a url', 'exa_mple.com', '-bad.example.com']) {
    assert.equal(parseTarget(bad), null, JSON.stringify(bad));
  }
});

test('isPrivate flags private, loopback, link-local and reserved ranges', () => {
  for (const a of ['10.1.2.3', '127.0.0.1', '169.254.169.254', '172.16.0.1', '172.31.255.255', '192.168.1.1', '100.64.0.1', '0.0.0.0']) {
    assert.equal(isPrivate(a, 4), true, a);
  }
  for (const a of ['::1', 'fc00::1', 'fd12:3456::1', 'fe80::1', '::ffff:10.0.0.1', '::ffff:127.0.0.1']) {
    assert.equal(isPrivate(a, 6), true, a);
  }
});

test('isPrivate lets public addresses through', () => {
  for (const a of ['1.1.1.1', '8.8.8.8', '172.32.0.1', '100.128.0.1']) assert.equal(isPrivate(a, 4), false, a);
  for (const a of ['2606:4700::1111', '::ffff:8.8.8.8']) assert.equal(isPrivate(a, 6), false, a);
});

test('check reports an unresolvable host as unreachable without throwing', async () => {
  const r = await check('does-not-exist.invalid', 443, { timeout: 2000 });
  assert.equal(r.verdict, 'unreachable');
  assert.equal(r.reachable, false);
});

test('classifyInfra recognises providers from headers and CNAMEs', () => {
  const { classifyInfra } = require('../lib/check');
  assert.equal(classifyInfra({ 'cf-ray': 'abc', server: 'cloudflare' }, []).provider.id, 'cloudflare');
  assert.equal(classifyInfra({ via: '1.1 x.cloudfront.net (CloudFront)' }, []).provider.id, 'cloudfront');
  assert.equal(classifyInfra({}, ['www.example.com.edgekey.net']).provider.id, 'akamai');
  assert.equal(classifyInfra({}, ['lb-123.eu-west-1.elb.amazonaws.com']).provider.id, 'aws-elb');
  assert.equal(classifyInfra({ 'x-served-by': 'cache-sjc1-SJC' }, []).provider.id, 'fastly');
  const plain = classifyInfra({ server: 'nginx/1.27.0', 'alt-svc': 'h3=":443"' }, []);
  assert.equal(plain.provider, null);
  assert.equal(plain.software, 'nginx');
  assert.equal(plain.http3, true);
  assert.equal(classifyInfra({ server: 'Apache-Coyote/1.1' }, []).software, 'java');
});

test('rate limiter allows the limit, then refuses until the window resets', () => {
  const { createLimiter } = require('../lib/ratelimit');
  const take = createLimiter({ limit: 3, windowMs: 1000 });
  assert.deepEqual([1, 2, 3, 4, 5].map(() => take('a', 0).ok), [true, true, true, false, false]);
  assert.equal(take('b', 0).ok, true, 'other clients are unaffected');
  assert.equal(take('a', 500).retryAfter, 1);
  assert.equal(take('a', 1000).ok, true, 'a new window starts');
});

test('rate limiter stays bounded and can be turned off', () => {
  const { createLimiter } = require('../lib/ratelimit');
  const take = createLimiter({ limit: 1, windowMs: 1000, maxKeys: 3 });
  for (const k of ['a', 'b', 'c', 'd', 'e']) assert.equal(take(k, 0).ok, true);
  assert.equal(take('e', 0).ok, false);
  const off = createLimiter({ limit: 0 });
  for (let i = 0; i < 50; i++) assert.equal(off('x').ok, true);
});
