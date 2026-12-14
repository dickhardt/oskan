// Derives fx/k2048-ualg from fx/k2048: the GREASE `use` key with "alg":"RS256" added,
// to separate the effect of the unregistered `use` from the missing `alg`. Reuses k2048's tokens.
import fs from 'node:fs'; import path from 'node:path'
const [src, dst] = process.argv.slice(2)
fs.mkdirSync(path.join(dst, 'sets'), { recursive: true })
for (const f of ['id_token.jwt', 'id_token_nokid.jwt', 'token-kid.jwt', 'token-nokid.jwt', 'js-tokens.json']) fs.copyFileSync(path.join(src, f), path.join(dst, f))
const [u, rsa1] = JSON.parse(fs.readFileSync(path.join(src, 'U-use-first.json'))).keys
const ua = { ...u, alg: 'RS256' }
const py = JSON.parse(fs.readFileSync(path.join(src, 'py-fixtures.json'))); py.cases = {}
for (const [n, keys] of Object.entries({ 'U-use-alg-first': [ua, rsa1], 'U-use-alg-last': [rsa1, ua] })) {
  const body = JSON.stringify({ keys }, null, 2)
  fs.writeFileSync(path.join(dst, n + '.json'), body); fs.writeFileSync(path.join(dst, 'sets', n + '.json'), body)
  py.cases[n] = { token: 'kid', keys }; py.cases[n + '-nokid'] = { token: 'nokid', keys }
}
fs.writeFileSync(path.join(dst, 'py-fixtures.json'), JSON.stringify(py, null, 1))
