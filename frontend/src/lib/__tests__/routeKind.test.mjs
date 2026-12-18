// node frontend/src/lib/__tests__/routeKind.test.mjs
import fs from 'node:fs'
import { routeOfCandidateTypes as r } from '../routeKind.js'

let ok = true
const eq = (label, got, want) => { if (got !== want) { console.log(`  !! ${label}: got ${got} want ${want}`); ok = false } else console.log(`  ${label}: OK`) }
eq('host-host is local', r('host', 'host'), 'local')
eq('a relay end is relayed', r('host', 'relay'), 'relayed')
eq('either end', r('relay', 'srflx'), 'relayed')
eq('server reflexive is direct', r('srflx', 'host'), 'direct')
eq('prflx is direct', r('prflx', 'prflx'), 'direct')
// The rule is spelled once: neither the link nor the diagnostics repeats it.
for (const f of ['../webrtc.js', '../linkdiag.js']) {
  const src = fs.readFileSync(new URL(f, import.meta.url), 'utf8')
  eq(`${f} does not repeat the rule`, /===\s*'relay'/.test(src) && /'local'/.test(src), false)
}
if (!ok) { console.log('FAIL'); process.exit(1) }
console.log('ROUTE KIND TESTS PASS')
