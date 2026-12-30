// Copyright 2026 Revetware LLC. Licensed under Apache-2.0.
// Synthetic fixtures only. Never log a proof, token or nonce.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { calculateJwkThumbprint, compactVerify, decodeProtectedHeader, importJWK } from 'jose';

const [thumbprint, ...proofs] = readFileSync(0, 'ascii').trim().split('\n');
assert.equal(proofs.length, 3);
const ids = new Set();
for (const [index, proof] of proofs.entries()) {
  const { alg, typ, jwk } = decodeProtectedHeader(proof);
  assert.equal(alg, 'ES256');
  assert.equal(typ, 'dpop+jwt');
  assert.deepEqual(Object.keys(jwk).sort(), ['crv', 'kty', 'x', 'y']);
  assert.equal(await calculateJwkThumbprint(jwk), thumbprint);
  const { payload } = await compactVerify(proof, await importJWK(jwk, alg), { algorithms: ['ES256'] });
  const claims = JSON.parse(new TextDecoder().decode(payload));
  assert.equal(claims.iat, 1800000000);
  assert.equal(claims.htm, 'POST');
  assert.equal(claims.htu, 'https://idp.example/' + (index === 0 ? 'par' : 'token'));
  assert.equal(claims.nonce, index === 2 ? 'challenge' : undefined);
  assert.equal(Object.hasOwn(claims, 'ath'), false);
  assert.match(claims.jti, /^[A-Za-z0-9_-]{43}$/);
  ids.add(claims.jti);
}
assert.equal(ids.size, 3);
console.log('Verified three distinct ES256 proofs with one public key.');
