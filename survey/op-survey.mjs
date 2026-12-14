#!/usr/bin/env node
// Survey of OpenID Provider metadata and JWK Sets.
//
// For each OP: fetch the discovery document, record every *_alg_values_supported
// parameter, fetch jwks_uri, and record each key's kty, alg, crv, use, kid and
// member names. Flags post-quantum algorithms and key types.
//
// Usage: node survey/op-survey.mjs [outdir]
// Writes <outdir>/<date>/raw/*.json and <outdir>/<date>/summary.json.
// Requires Node 18+ (global fetch). No dependencies.

import { mkdir, writeFile } from 'node:fs/promises'
import { join } from 'node:path'

// OPs that Hellō federates with, plus regional and tenant variants of the same
// OPs. Hellō itself is not included.
const OPS = [
  { name: 'Apple', discovery: 'https://appleid.apple.com/.well-known/openid-configuration' },
  { name: 'Facebook', discovery: 'https://www.facebook.com/.well-known/openid-configuration' },
  { name: 'GitLab', discovery: 'https://gitlab.com/.well-known/openid-configuration' },
  { name: 'Google', discovery: 'https://accounts.google.com/.well-known/openid-configuration' },
  { name: 'LINE', discovery: 'https://access.line.me/.well-known/openid-configuration' },
  { name: 'Microsoft (consumers)', discovery: 'https://login.microsoftonline.com/consumers/v2.0/.well-known/openid-configuration' },
  { name: 'Microsoft (common)', discovery: 'https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration' },
  { name: 'Microsoft (organizations)', discovery: 'https://login.microsoftonline.com/organizations/v2.0/.well-known/openid-configuration' },
  { name: 'Twitch', discovery: 'https://id.twitch.tv/oauth2/.well-known/openid-configuration' },
  { name: 'Yahoo', discovery: 'https://api.login.yahoo.com/.well-known/openid-configuration' },
  { name: 'Zoho (com)', discovery: 'https://accounts.zoho.com/.well-known/openid-configuration' },
  { name: 'Zoho (eu)', discovery: 'https://accounts.zoho.eu/.well-known/openid-configuration' },
  { name: 'Zoho (in)', discovery: 'https://accounts.zoho.in/.well-known/openid-configuration' },
  { name: 'Zoho (jp)', discovery: 'https://accounts.zoho.jp/.well-known/openid-configuration' },
  { name: 'Zoho (com.au)', discovery: 'https://accounts.zoho.com.au/.well-known/openid-configuration' },
  { name: 'Zoho (zohocloud.ca)', discovery: 'https://accounts.zohocloud.ca/.well-known/openid-configuration' },
  { name: 'Zoho (sa)', discovery: 'https://accounts.zoho.sa/.well-known/openid-configuration' },
  // Providers Hellō uses as OAuth 2.0 only. Probed for a discovery document.
  { name: 'Discord', discovery: 'https://discord.com/.well-known/openid-configuration', oauthOnly: true },
  { name: 'GitHub', discovery: 'https://github.com/.well-known/openid-configuration', oauthOnly: true },
  { name: 'Instagram', discovery: 'https://api.instagram.com/.well-known/openid-configuration', oauthOnly: true },
  { name: 'Mastodon (mastodon.social)', discovery: 'https://mastodon.social/.well-known/openid-configuration', oauthOnly: true },
  { name: 'Reddit', discovery: 'https://www.reddit.com/.well-known/openid-configuration', oauthOnly: true },
  { name: 'Tumblr', discovery: 'https://www.tumblr.com/.well-known/openid-configuration', oauthOnly: true },
  { name: 'WordPress.com', discovery: 'https://public-api.wordpress.com/.well-known/openid-configuration', oauthOnly: true },
  { name: 'X (Twitter)', discovery: 'https://x.com/.well-known/openid-configuration', oauthOnly: true },
]

// Registered JWS alg values (RFC 7518, RFC 8037, RFC 8812, RFC 9864, RFC 9964).
const CLASSICAL_ALGS = new Set([
  'HS256', 'HS384', 'HS512', 'RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512',
  'PS256', 'PS384', 'PS512', 'none', 'EdDSA', 'Ed25519', 'Ed448', 'ES256K',
  'ESP256', 'ESP384', 'ESP512', 'RS1',
])
const PQC_RE = /ML-?DSA|SLH-?DSA|FN-?DSA|Falcon|Dilithium|SPHINCS|LMS|XMSS|composite|MLDSA/i
const PQC_KTY = new Set(['AKP', 'ML-DSA', 'MLDSA', 'LMS', 'HSS-LMS'])

const TIMEOUT_MS = 15000
const UA = 'oskan-op-survey/1.0'

async function get(url) {
  const ctrl = new AbortController()
  const t = setTimeout(() => ctrl.abort(), TIMEOUT_MS)
  try {
    const res = await fetch(url, { signal: ctrl.signal, redirect: 'follow', headers: { accept: 'application/json', 'user-agent': UA } })
    const text = await res.text()
    let json = null
    try { json = JSON.parse(text) } catch {}
    return {
      url,
      finalUrl: res.url,
      status: res.status,
      contentType: res.headers.get('content-type'),
      cacheControl: res.headers.get('cache-control'),
      bytes: Buffer.byteLength(text),
      json,
    }
  } catch (e) {
    return { url, error: String(e.cause?.code || e.name || e) }
  } finally {
    clearTimeout(t)
  }
}

function algLists(meta) {
  const out = {}
  for (const [k, v] of Object.entries(meta)) {
    if (/_alg_values_supported$|_enc_values_supported$|signing_alg|_algs?_supported$/.test(k)) out[k] = v
  }
  return out
}

// Modulus bit length, ignoring leading zero bytes.
function rsaBits(n) {
  const b = Buffer.from(n, 'base64url')
  let i = 0
  while (i < b.length && b[i] === 0) i++
  return i === b.length ? 0 : (b.length - i - 1) * 8 + (32 - Math.clz32(b[i]))
}

function classifyKey(k) {
  const members = Object.keys(k).sort()
  const pqc = PQC_KTY.has(k.kty) || PQC_RE.test(k.alg || '') || PQC_RE.test(k.crv || '')
  return {
    kid: k.kid ?? null,
    kty: k.kty ?? null,
    alg: k.alg ?? null,
    crv: k.crv ?? null,
    use: k.use ?? null,
    key_ops: k.key_ops ?? null,
    rsaBits: k.kty === 'RSA' && typeof k.n === 'string' ? rsaBits(k.n) : null,
    hasX5c: Array.isArray(k.x5c),
    members,
    pqc,
  }
}

function analyzeJwks(jwks) {
  const keys = Array.isArray(jwks?.keys) ? jwks.keys.map(classifyKey) : []
  const kids = keys.map((k) => k.kid).filter(Boolean)
  return {
    keyCount: keys.length,
    keys,
    ktys: [...new Set(keys.map((k) => k.kty))],
    algs: [...new Set(keys.map((k) => k.alg))],
    allHaveKid: keys.every((k) => k.kid),
    allHaveAlg: keys.every((k) => k.alg),
    allHaveUse: keys.every((k) => k.use),
    duplicateKids: kids.filter((k, i) => kids.indexOf(k) !== i),
    topLevelMembers: jwks ? Object.keys(jwks).sort() : [],
    pqcKeys: keys.filter((k) => k.pqc).length,
  }
}

function analyzeMeta(meta) {
  const lists = algLists(meta)
  const idt = meta.id_token_signing_alg_values_supported
  const allAlgs = Object.values(lists).flat().filter((a) => typeof a === 'string')
  return {
    issuer: meta.issuer,
    jwks_uri: meta.jwks_uri,
    otherKeyUris: Object.keys(meta).filter((k) => /keys?_uri|jwks/.test(k) && k !== 'jwks_uri'),
    algLists: lists,
    hasIdTokenAlgList: Array.isArray(idt),
    idTokenAlgs: idt ?? null,
    unregisteredAlgs: [...new Set(allAlgs.filter((a) => !CLASSICAL_ALGS.has(a) && !/^(A\d+|RSA|ECDH|dir|PBES)/.test(a)))],
    pqcAlgs: [...new Set(allAlgs.filter((a) => PQC_RE.test(a)))],
  }
}

async function surveyOp(op) {
  const d = await get(op.discovery)
  const row = { name: op.name, discovery: op.discovery, oauthOnly: !!op.oauthOnly, discoveryStatus: d.status ?? d.error }
  const raw = { discovery: d }
  if (d.status === 200 && !d.json) row.discoveryStatus = `200, not JSON (${d.contentType})`
  if (!d.json || d.status !== 200) return { row, raw }
  row.discoveryContentType = d.contentType
  row.discoveryCacheControl = d.cacheControl
  row.discoveryBytes = d.bytes
  row.metadata = analyzeMeta(d.json)
  if (d.json.jwks_uri) {
    const j = await get(d.json.jwks_uri)
    raw.jwks = j
    row.jwksStatus = j.status ?? j.error
    row.jwksContentType = j.contentType
    row.jwksCacheControl = j.cacheControl
    row.jwksBytes = j.bytes
    if (j.json) row.jwks = analyzeJwks(j.json)
    // Algorithms the OP advertises for ID Tokens with no key in the JWK Set.
    if (row.jwks && Array.isArray(row.metadata.idTokenAlgs)) {
      const keyAlgs = new Set(row.jwks.algs.filter(Boolean))
      row.idTokenAlgsWithoutKeyAlg = row.metadata.idTokenAlgs.filter((a) => a !== 'none' && !a.startsWith('HS') && !keyAlgs.has(a))
    }
  }
  return { row, raw }
}

const outRoot = process.argv[2] || new URL('./data', import.meta.url).pathname
const date = new Date().toISOString().slice(0, 10)
const outDir = join(outRoot, date)
await mkdir(join(outDir, 'raw'), { recursive: true })

const results = await Promise.all(OPS.map(surveyOp))
for (const { row, raw } of results) {
  const slug = row.name.normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/-$/, '')
  await writeFile(join(outDir, 'raw', `${slug}.json`), JSON.stringify(raw, null, 2))
}
const summary = { surveyedAt: new Date().toISOString(), ops: results.map((r) => r.row) }
await writeFile(join(outDir, 'summary.json'), JSON.stringify(summary, null, 2))

// Console report
for (const r of summary.ops) {
  if (!r.metadata) { console.log(`${r.name}: discovery ${r.discoveryStatus}`); continue }
  const m = r.metadata, j = r.jwks
  console.log(`\n${r.name}  [${m.issuer}]`)
  console.log(`  alg lists: ${JSON.stringify(m.algLists)}`)
  if (m.otherKeyUris.length) console.log(`  other key URIs: ${m.otherKeyUris}`)
  if (m.unregisteredAlgs.length) console.log(`  unregistered algs: ${m.unregisteredAlgs}`)
  console.log(`  jwks ${r.jwksStatus} ${r.jwksBytes}B ${r.jwksContentType} cache=${r.jwksCacheControl}`)
  if (j) {
    console.log(`  keys=${j.keyCount} kty=${j.ktys} alg=${j.algs} kid:${j.allHaveKid} alg:${j.allHaveAlg} use:${j.allHaveUse} dupKids=${j.duplicateKids} pqc=${j.pqcKeys} top=${j.topLevelMembers}`)
    for (const k of j.keys) console.log(`    ${k.kid} ${k.kty}/${k.alg}/${k.crv ?? ''}/${k.use} bits=${k.rsaBits ?? ''} [${k.members}]`)
  }
  if (r.idTokenAlgsWithoutKeyAlg?.length) console.log(`  advertised ID Token algs with no key carrying that alg: ${r.idTokenAlgsWithoutKeyAlg}`)
}
console.log(`\nWrote ${outDir}`)
