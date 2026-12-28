
# x-signature (kuliah.unsia.ac.id / api.edlink.id)

Source: dl/js/14_475b2f0.js (webpack module, axios interceptor)

Trigger: request header `xsn: '1'` (set by /actions/collect calls). Signs only when body != null.

Algorithm (verified from deobfuscated code):
- msg = (typeof data === 'string' ? data : JSON.stringify(data)) + Date.now() + crypto.randomUUID()
- key = route.query.t (from SSO, via helper c(route,$cookies)) || store.state.token || $cookies.get('token')
  (same raw token value used for `Authorization: Bearer <token>`)
- sig = HmacSHA256(msg, key).toString() (hex, 64 chars)

Headers set:
- X-Signature: sig
- X-Timestamp: Date.now() (ms)
- X-Nonce: uuid v4

Key NOT recoverable from HAR: capture started after page load; token lives in route.query.t / cookie `token`, neither recorded. Recapture HAR including the SSO redirect (?t=...) or grab the cookie to verify end-to-end.

String table for bundle 14 extracted+rotated -> dl/strtab14r.json (offset 0x188, rotation 421).
