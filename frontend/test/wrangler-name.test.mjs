// The site at tunlion.autumated.com is served by the Cloudflare Worker named
// "filament". wrangler deploys to the Worker its config names, so a config
// naming any other Worker makes `wrangler deploy` create a stray Worker and
// leave the site as it was. Run with: node test/wrangler-name.test.mjs
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'

let passed = 0
const t = (name, fn) => { fn(); passed++; console.log('  ok -', name) }

// wrangler.jsonc as JSON: comments outside strings and trailing commas removed.
function parseJsonc(text) {
  let out = ''
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    if (c === '"') {
      let j = i + 1
      while (j < text.length && text[j] !== '"') j += text[j] === '\\' ? 2 : 1
      out += text.slice(i, j + 1)
      i = j
    } else if (c === '/' && text[i + 1] === '/') {
      while (i < text.length && text[i] !== '\n') i++
      out += '\n'
    } else if (c === '/' && text[i + 1] === '*') {
      i = text.indexOf('*/', i + 2) + 1
    } else {
      out += c
    }
  }
  return JSON.parse(out.replace(/,(\s*[}\]])/g, '$1'))
}

const config = parseJsonc(readFileSync(new URL('../wrangler.jsonc', import.meta.url), 'utf8'))

t('the site config names the Worker bound to tunlion.autumated.com', () => {
  assert.equal(config.name, 'filament')
})
t('no environment names another Worker', () => {
  for (const [env, c] of Object.entries(config.env ?? {})) {
    assert.equal(c.name ?? 'filament', 'filament', `env ${env}`)
  }
})

console.log(`${passed} passed`)
