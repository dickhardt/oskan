// Runs harness-js adapters (tested and replica) against directory fixtures from extra/gen.mjs.
// Usage: node run-extra.mjs <path-to-harness-js> <fxdir>...
import fs from 'node:fs'
import path from 'node:path'
import { pathToFileURL } from 'node:url'
const [hdir, ...dirs] = process.argv.slice(2)
const { adapters, close } = await import(pathToFileURL(path.resolve(hdir, 'adapters.mjs')))
for (const d of dirs) {
  const tok = JSON.parse(fs.readFileSync(path.join(d, 'js-tokens.json'), 'utf8'))
  const sets = fs.readdirSync(d).filter((f) => f.endsWith('.json') && f !== 'js-tokens.json' && f !== 'py-fixtures.json').sort()
  for (const [name, fn] of Object.entries(adapters)) {
    for (const s of sets) {
      for (const t of ['kid', 'nokid']) {
        const jwks = JSON.parse(fs.readFileSync(path.join(d, s), 'utf8'))
        let r
        try { await fn(tok[t], jwks); r = 'PASS' } catch (e) {
          r = `FAIL ${e?.code ? `[${e.code}] ` : ''}${e?.constructor?.name ?? typeof e}: ${(e?.message ?? String(e)).slice(0, 140)}`
        }
        console.log(`${path.basename(d)}\t${s.replace('.json', '')}\t${t}\t${name}\t${r}`)
      }
    }
  }
}
close()
