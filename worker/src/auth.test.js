import test from 'node:test';
import assert from 'node:assert/strict';
import { configuredToken, ctEq, healthzResponse, isAuthorized } from './auth.js';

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

test('health check leaks nothing beyond ok', async () => {
  const res = healthzResponse(req());
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.deepEqual(body, { ok: true });
  assert.equal(body.provisioned, undefined);
  assert.equal(body.version, undefined);
});
