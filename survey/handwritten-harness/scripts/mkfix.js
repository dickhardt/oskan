const crypto = require('crypto'); const fs = require('fs');
const out = process.argv[2];
const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const rsa = { ...publicKey.export({ format: 'jwk' }), kid: 'rsa1', alg: 'RS256', use: 'sig' };
const akp = { kty: 'AKP', alg: 'ML-DSA-44', kid: 'mldsa1', use: 'sig', pub: crypto.randomBytes(1312).toString('base64url') };
const grease = { kty: 'GREASE-7a1f', alg: 'GREASE-3c9d', kid: 'grease1', use: 'sig' };
const ecGrease = { kty: 'EC', crv: 'GREASE-crv-5e', alg: 'ES256', kid: 'ecgrease1', use: 'sig', x: crypto.randomBytes(32).toString('base64url'), y: crypto.randomBytes(32).toString('base64url') };
const sets = {
  'rsa_only': [rsa],
  'akp_first': [akp, rsa],
  'akp_last': [rsa, akp],
  'grease_kty_last': [rsa, grease],
  'grease_crv_last': [rsa, ecGrease],
};
for (const [n, keys] of Object.entries(sets)) fs.writeFileSync(`${out}/${n}.json`, JSON.stringify({ keys }));
