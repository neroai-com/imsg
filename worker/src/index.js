// Edge Worker entry point for ClearADI (`apple_adi` WASM).
//
// Endpoints:
//   GET|HEAD /healthz           -> {"ok":true,"provisioned":bool}
//   GET  / or /anisette         -> Anisette v1 flat headers JSON
//   GET|POST /v3/get_headers    -> Anisette v3 {"result":"Headers", ...}
//   POST /v3/provision          -> Force fresh provisioning (requires API_TOKEN to be configured)
//
// Set the `API_TOKEN` secret in Wrangler to require `Authorization: Bearer <token>`.

import wasmModule from '../pkg/apple_adi_bg.wasm';
import { AdiClient } from './adi.js';

let client = null;
let clientPromise = null;

function ctEq(a, b) {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) diff |= ab[i] ^ bb[i];
  return diff === 0;
}

function isAuthorized(request, env) {
  if (!env || !env.API_TOKEN) return true;
  const auth = request.headers.get('Authorization') || '';
  return ctEq(auth, `Bearer ${env.API_TOKEN}`);
}

async function getClient() {
  if (client) return client;
  if (!clientPromise) {
    clientPromise = (async () => {
      const c = new AdiClient({ wasmModule });
      await c.init();
      await c.provision();
      return c;
    })();
    try {
      client = await clientPromise;
    } catch (e) {
      clientPromise = null;
      throw e;
    }
    return client;
  }
  client = await clientPromise;
  return client;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (url.pathname === '/healthz') {
      if (request.method === 'HEAD') {
        return new Response(null, { status: 200 });
      }
      if (request.method !== 'GET') {
        return new Response('method not allowed', { status: 405 });
      }
      return Response.json({ ok: true, provisioned: Boolean(client && client.pb) });
    }

    if (!isAuthorized(request, env)) {
      return Response.json(
        { result: 'Unauthorized', error: 'invalid Bearer token' },
        { status: 401 },
      );
    }

    try {
      if ((url.pathname === '/' || url.pathname === '/anisette') && request.method === 'GET') {
        const c = await getClient();
        return Response.json(await c.anisette());
      }
      if (
        url.pathname === '/v3/get_headers' &&
        (request.method === 'GET' || request.method === 'POST')
      ) {
        const c = await getClient();
        const headers = await c.anisette();
        return Response.json({ result: 'Headers', ...headers });
      }
      if (url.pathname === '/v3/provision' && request.method === 'POST') {
        if (!env || !env.API_TOKEN) {
          return Response.json(
            { error: 'POST /v3/provision requires API_TOKEN secret to be configured' },
            { status: 403 },
          );
        }
        const c = await getClient();
        const pb = await c.provision();
        return Response.json({ result: 'Provisioned', ok: true, state_bytes: pb.length });
      }
      return Response.json({ error: 'not found' }, { status: 404 });
    } catch (e) {
      return Response.json({ error: String(e) }, { status: 500 });
    }
  },
};
