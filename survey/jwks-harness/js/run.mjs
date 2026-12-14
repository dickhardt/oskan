import { cases } from './cases.mjs'
import { adapters, close } from './adapters.mjs'
import fs from 'node:fs'

const results = {}
for (const [name, fn] of Object.entries(adapters)) {
  results[name] = {}
  for (const c of cases) {
    try {
      await fn(c.token, structuredClone(c.jwks))
      results[name][c.id] = 'PASS'
    } catch (e) {
      const msg = `${e?.constructor?.name ?? typeof e}: ${(e?.message ?? String(e)).slice(0, 140)}`
      results[name][c.id] = `FAIL ${e?.code ? `[${e.code}] ` : ''}${msg}`
    }
  }
}
close()
fs.writeFileSync(new URL('./results.json', import.meta.url), JSON.stringify({ cases: cases.map(({ id, desc }) => ({ id, desc })), results }, null, 2))
for (const [name, r] of Object.entries(results)) {
  console.log(`\n### ${name}`)
  for (const [id, v] of Object.entries(r)) console.log(`${id.padEnd(34)} ${v}`)
}
