// Edge Worker entry point for ClearADI (`apple_adi` WASM).
//
// Endpoints:
//   GET|HEAD /healthz           -> {"ok":true}
//   GET  / or /anisette         -> Anisette v1 flat headers JSON
//   GET|POST /v3/get_headers    -> Anisette v3 {"result":"Headers", ...}
//   POST /v3/provision          -> Force fresh provisioning (requires API_TOKEN)
//
// `API_TOKEN` is mandatory. Requests fail closed when it is unset.
// Only `/healthz` is unauthenticated, and it returns `{"ok":true}` with no other fields.
// Non-loopback requests must be HTTPS. Cloudflare terminates TLS at the edge;
// this handler still refuses plain-HTTP requests whose host is not loopback.

import wasmModule from '../pkg/apple_adi_bg.wasm';
import { AdiClient } from './adi.js';
import { healthzResponse, isAuthorized, tlsOrLoopbackAllowed, tlsRequiredResponse } from './auth.js';

let client = null;
let clientPromise = null;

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

    if (!tlsOrLoopbackAllowed(request)) {
      return tlsRequiredResponse();
    }

    if (url.pathname === '/healthz') {
      return healthzResponse(request);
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
