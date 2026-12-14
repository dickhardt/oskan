import crypto from 'node:crypto'

const b64u = (buf) => Buffer.from(buf).toString('base64url')

const kp = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
const kp2 = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' })

const pubJwk = kp.publicKey.export({ format: 'jwk' })
const pub2Jwk = kp2.publicKey.export({ format: 'jwk' })
const ecJwk = ec.publicKey.export({ format: 'jwk' })

export const ISS = 'https://op.example'
export const AUD = 'client-1'
export const NONCE = 'n-0S6_WzA2Mj'

export const RSA1 = { kty: 'RSA', kid: 'rsa-1', alg: 'RS256', use: 'sig', n: pubJwk.n, e: pubJwk.e }

export function sign({ kid = 'rsa-1', alg = 'RS256' } = {}) {
  const header = { alg, typ: 'JWT' }
  if (kid !== null) header.kid = kid
  const now = Math.floor(Date.now() / 1000)
  const payload = { iss: ISS, sub: 'user-1', aud: AUD, iat: now, exp: now + 600, nonce: NONCE }
  const input = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}`
  const sig = crypto.sign('sha256', Buffer.from(input), kp.privateKey)
  return `${input}.${b64u(sig)}`
}

const S = {
  S1: { kty: 'AKP', alg: 'ML-DSA-65', kid: 'pq-1', use: 'sig', pub: b64u(crypto.randomBytes(1952)) },
  S2: { kty: 'urn:openid:params:oskan:grease:4c7e', kid: 'grease-1', alg: 'urn:openid:params:oskan:grease:a05d', x: 'q83vEjRWeJA' },
  S3: { kty: 'RSA', kid: 'grease-2', alg: 'urn:openid:params:oskan:grease:77f1', n: b64u(crypto.randomBytes(256)), e: 'AQAB' },
  S4: { kty: 'EC', kid: 'grease-3', crv: 'urn:openid:params:oskan:grease:19c3', x: b64u(crypto.randomBytes(32)), y: b64u(crypto.randomBytes(32)) },
}

const r = (extra) => ({ ...RSA1, ...extra })
const without = (o, ...ks) => { const c = { ...o }; for (const k of ks) delete c[k]; return c }
const OTHER_RSA = { kty: 'RSA', kid: 'rsa-2', alg: 'RS256', use: 'sig', n: pub2Jwk.n, e: pub2Jwk.e }
const WRONG_RSA_SAME_KID = { ...OTHER_RSA, kid: 'rsa-1' }
const EC_SAME_KID = { kty: 'EC', kid: 'rsa-1', crv: 'P-256', x: ecJwk.x, y: ecJwk.y, use: 'sig' }

export const cases = []
const add = (id, desc, keys, tokenOpts) => cases.push({ id, desc, jwks: { keys }, token: sign(tokenOpts) })

for (const [k, v] of Object.entries(S)) {
  add(`${k}-before`, `${k} before RSA key, JWS kid rsa-1`, [v, RSA1])
  add(`${k}-after`, `${k} after RSA key, JWS kid rsa-1`, [RSA1, v])
  add(`${k}-before-nokid`, `${k} before RSA key, JWS without kid`, [v, RSA1], { kid: null })
  add(`${k}-after-nokid`, `${k} after RSA key, JWS without kid`, [RSA1, v], { kid: null })
}
add('S2noalg-before', 'S2 without alg member, before RSA key', [without(S.S2, 'alg'), RSA1])
add('S1noalg-before', 'S1 (AKP) without alg member, before RSA key', [without(S.S1, 'alg'), RSA1])
add('ALL-before', 'S1..S4 all before RSA key', [S.S1, S.S2, S.S3, S.S4, RSA1])

add('P01-base', 'kid,alg RS256,use sig', [RSA1])
add('P02-use-enc', 'use enc', [r({ use: 'enc' })])
add('P03-no-use-no-keyops', 'no use, no key_ops', [without(RSA1, 'use')])
add('P04-keyops-verify-only', 'key_ops [verify], no use', [r({ key_ops: ['verify'], use: undefined })].map((k) => without(k, 'use')))
add('P05-keyops-encrypt-only', 'key_ops [encrypt], no use', [without(r({ key_ops: ['encrypt'] }), 'use')])
add('P06-use-sig-keyops-encrypt', 'use sig + key_ops [encrypt]', [r({ key_ops: ['encrypt'] })])
add('P07-use-enc-keyops-verify', 'use enc + key_ops [verify]', [r({ use: 'enc', key_ops: ['verify'] })])
add('P08-use-sig-keyops-verify', 'use sig + key_ops [verify]', [r({ key_ops: ['verify'] })])
add('P09-use-unknown', 'use "foo"', [r({ use: 'foo' })])
add('P10-alg-RS384', 'key alg RS384 (JWS RS256)', [r({ alg: 'RS384' })])
add('P11-no-alg', 'no key alg', [without(RSA1, 'alg')])
add('P12-x5c-garbage', 'x5c ["AAAA"], x5t garbage', [r({ x5c: ['AAAA'], x5t: 'AAAA' })])
add('P13-unregistered', 'unregistered members issuer, xvalue', [r({ issuer: 'https://op.example', xvalue: 'abc' })])
add('P14-dupkid-wrong-first', 'duplicate kid, wrong RSA key first', [WRONG_RSA_SAME_KID, RSA1])
add('P15-dupkid-wrong-last', 'duplicate kid, wrong RSA key last', [RSA1, WRONG_RSA_SAME_KID])
add('P16-nokid-single', 'JWS no kid, single RSA key', [RSA1], { kid: null })
add('P17-nokid-two-rsa', 'JWS no kid, two RSA keys (rsa-1, rsa-2)', [RSA1, OTHER_RSA], { kid: null })
add('P18-key-no-kid', 'JWS kid rsa-1, key has no kid', [without(RSA1, 'kid')])
add('P19-ec-same-kid-first', 'EC key with kid rsa-1 before RSA rsa-1', [EC_SAME_KID, RSA1])
add('P20-other-kid-only', 'JWS kid rsa-1, set only has rsa-2 (control: must fail)', [OTHER_RSA])
add('P21-nokid-key-no-kid-plus-other', 'JWS no kid, kid-less RSA1 + rsa-2', [without(RSA1, 'kid'), OTHER_RSA], { kid: null })
add('P22-nokid-no-use', 'JWS no kid, single RSA key without use', [without(RSA1, 'use')], { kid: null })
add('P23-nokid-two-rsa-reversed', 'JWS no kid, rsa-2 then rsa-1', [OTHER_RSA, RSA1], { kid: null })
add('P24-ec-same-kid-last', 'EC key with kid rsa-1 after RSA rsa-1', [RSA1, EC_SAME_KID])
add('P25-keyops-verify-sign', 'use sig + key_ops [verify, sign] on public key', [r({ key_ops: ['verify', 'sign'] })])
add('P26-no-use-dup-kid-enc-first', 'same kid: use enc RSA (wrong key) first, use sig RSA1 second', [{ ...WRONG_RSA_SAME_KID, use: 'enc' }, RSA1])
