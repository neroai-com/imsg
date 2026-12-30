// Bearer-token helpers for the ClearADI worker.
// Auth fails closed when API_TOKEN is unset. Comparison is constant-time.

export function ctEq(a, b) {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) diff |= ab[i] ^ bb[i];
  return diff === 0;
}

export function configuredToken(env) {
  const token = env && typeof env.API_TOKEN === 'string' ? env.API_TOKEN.trim() : '';
  return token.length > 0 ? token : null;
}

export function isAuthorized(request, env) {
  const token = configuredToken(env);
  if (!token) return false;
  const auth = request.headers.get('Authorization') || '';
  return ctEq(auth, `Bearer ${token}`);
}

export function healthzResponse(request) {
  if (request.method === 'HEAD') {
    return new Response(null, { status: 200 });
  }
  if (request.method !== 'GET') {
    return new Response('method not allowed', { status: 405 });
  }
  return Response.json({ ok: true });
}
