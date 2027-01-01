import test from 'node:test';
import assert from 'node:assert/strict';
import {
  configuredToken,
  ctEq,
  healthzResponse,
  isAuthorized,
  tlsOrLoopbackAllowed,
} from './auth.js';

function req(headers = {}, method = 'GET') {
  return {
    method,
    headers: {
      get(name) {
        return headers[name] ?? headers[name.toLowerCase()] ?? null;
      },
    },
  };
}

test('auth fails closed when API_TOKEN is unset', () => {
  assert.equal(configuredToken({}), null);
  assert.equal(configuredToken({ API_TOKEN: '' }), null);
  assert.equal(isAuthorized(req({ Authorization: 'Bearer anything' }), {}), false);
  assert.equal(isAuthorized(req(), { API_TOKEN: 'secret' }), false);
});

test('auth accepts only the exact Bearer token', () => {
  const env = { API_TOKEN: 'secret' };
  assert.equal(isAuthorized(req({ Authorization: 'Bearer secret' }), env), true);
  assert.equal(isAuthorized(req({ Authorization: 'Bearer secreT' }), env), false);
  assert.equal(isAuthorized(req({ Authorization: 'Bearer secret-extra' }), env), false);
});

test('constant-time compare rejects length and content mismatches', () => {
  assert.equal(ctEq('abc', 'abc'), true);
  assert.equal(ctEq('abc', 'abd'), false);
  assert.equal(ctEq('abc', 'ab'), false);
});

test('plain HTTP is allowed only on loopback', () => {
  assert.equal(tlsOrLoopbackAllowed({ url: 'https://anisette.example/healthz' }), true);
  assert.equal(tlsOrLoopbackAllowed({ url: 'http://127.0.0.1:8787/healthz' }), true);
  assert.equal(tlsOrLoopbackAllowed({ url: 'http://localhost:8787/v3/get_headers' }), true);
  assert.equal(tlsOrLoopbackAllowed({ url: 'http://[::1]:8787/' }), true);
  assert.equal(tlsOrLoopbackAllowed({ url: 'http://anisette.example/healthz' }), false);
  assert.equal(tlsOrLoopbackAllowed({ url: 'http://192.168.1.10:8787/' }), false);
  assert.equal(tlsOrLoopbackAllowed({ url: 'http://127.example.com/healthz' }), false);
  assert.equal(tlsOrLoopbackAllowed({ url: 'http://127.0.0.1.example.com/' }), false);
  assert.equal(tlsOrLoopbackAllowed({ url: 'http://localhost./' }), false);
  assert.equal(tlsOrLoopbackAllowed({ url: 'http://127.0.0.2:8787/healthz' }), true);
});

test('health check leaks nothing beyond ok', async () => {
  const res = healthzResponse(req());
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.deepEqual(body, { ok: true });
  assert.equal(body.provisioned, undefined);
  assert.equal(body.version, undefined);
});
