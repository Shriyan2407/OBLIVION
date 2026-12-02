/*
 * OBLIVION (browser) - addition-only BFV homomorphic encryption.
 *
 * Educational. This is the client-side half of the private-aggregation demo:
 * data is encrypted here, in the browser, so the server only ever sees
 * ciphertext. Only addition is implemented (that is all private aggregation
 * needs); the full add+multiply engine lives in the Python package.
 *
 * Smaller ring (n = 128) than the Python default so it stays snappy on a phone.
 * Not side-channel hardened; uses a simple PRNG. Do not use for real secrets.
 *
 * Works in the browser (window.OBLIVION) and in Node (module.exports) so the
 * exact same code can be unit-tested.
 */
(function (global) {
  "use strict";

  const N = 128;
  const Q = 1125899906844161n;   // 51-bit prime
  const T = 256n;                // plaintext modulus
  const DELTA = Q / T;

  function mod(x, q) { const r = x % q; return r < 0n ? r + q : r; }

  // mulberry32: small deterministic PRNG returning a float in [0,1).
  function makeRng(seed) {
    let a = seed >>> 0;
    return function () {
      a = (a + 0x6D2B79F5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  function randUniform(rng) {
    const hi = BigInt(Math.floor(rng() * 0x100000000));
    const lo = BigInt(Math.floor(rng() * 0x100000000));
    return mod((hi << 32n) | lo, Q);
  }
  function samplePolyUniform(rng) { const p = []; for (let i = 0; i < N; i++) p.push(randUniform(rng)); return p; }
  function samplePolyTernary(rng) { const p = []; for (let i = 0; i < N; i++) p.push(mod(BigInt(Math.floor(rng() * 3) - 1), Q)); return p; }
  function samplePolyError(rng, eta) {
    eta = eta || 2;
    const p = [];
    for (let i = 0; i < N; i++) {
      let a = 0, b = 0;
      for (let j = 0; j < eta; j++) { a += rng() < 0.5 ? 0 : 1; b += rng() < 0.5 ? 0 : 1; }
      p.push(mod(BigInt(a - b), Q));
    }
    return p;
  }

  function zero() { return new Array(N).fill(0n); }
  function polyAdd(a, b) { const p = []; for (let i = 0; i < N; i++) p.push(mod(a[i] + b[i], Q)); return p; }
  function polySub(a, b) { const p = []; for (let i = 0; i < N; i++) p.push(mod(a[i] - b[i], Q)); return p; }
  function polyMul(a, b) {               // negacyclic schoolbook multiply mod Q
    const prod = new Array(2 * N).fill(0n);
    for (let i = 0; i < N; i++) {
      const ai = a[i];
      if (ai === 0n) continue;
      for (let j = 0; j < N; j++) prod[i + j] = mod(prod[i + j] + ai * b[j], Q);
    }
    const out = [];
    for (let i = 0; i < N; i++) out.push(mod(prod[i] - prod[i + N], Q));
    return out;
  }

  function keygen(rng) {
    const s = samplePolyTernary(rng);
    const a = samplePolyUniform(rng);
    const e = samplePolyError(rng);
    const p0 = polySub(zero(), polyAdd(polyMul(a, s), e));   // -(a*s + e)
    return { pk: { p0: p0, p1: a }, sk: { s: s } };
  }

  function encrypt(pk, m, rng) {
    const u = samplePolyTernary(rng);
    const e1 = samplePolyError(rng);
    const e2 = samplePolyError(rng);
    const scaled = m.map(function (x) { return mod(DELTA * mod(BigInt(x), T), Q); });
    const c0 = polyAdd(polyAdd(polyMul(pk.p0, u), e1), scaled);
    const c1 = polyAdd(polyMul(pk.p1, u), e2);
    return [c0, c1];
  }

  function decrypt(sk, ct) {
    const v = polyAdd(ct[0], polyMul(ct[1], sk.s));
    const out = [];
    for (let i = 0; i < N; i++) out.push(Number(mod((T * v[i] + Q / 2n) / Q, T)));   // round(t*v/q) mod t
    return out;
  }

  function add(c1, c2) { return [polyAdd(c1[0], c2[0]), polyAdd(c1[1], c2[1])]; }

  const api = { N: N, Q: Q, T: T, makeRng: makeRng, keygen: keygen, encrypt: encrypt, decrypt: decrypt, add: add };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  global.OBLIVION = api;
})(typeof window !== "undefined" ? window : globalThis);
