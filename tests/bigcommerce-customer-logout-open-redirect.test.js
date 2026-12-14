/**
 * Security spec for the BigCommerce customer logout redirect.
 *
 * These tests fail while a caller-supplied redirect_to can send the browser
 * to another host. They pass once every redirect the logout response issues
 * stays on the store host. They do not require a particular status code,
 * body, or allow-list shape.
 *
 * Run: node --test tests/bigcommerce-customer-logout-open-redirect.test.js
 */
const assert = require('node:assert/strict')
const fs = require('fs')
const http = require('http')
const Module = require('module')
const path = require('path')
const { after, before, test } = require('node:test')
const { parse: parseUrl } = require('url')
const ts = require('typescript')

const root = path.resolve(__dirname, '..')

// Placeholder store configuration. The logout route reads these while the
// module loads and does not call the store API.
process.env.COMMERCE_PROVIDER = 'bigcommerce'
process.env.BIGCOMMERCE_STOREFRONT_API_URL = 'https://store.example/graphql'
process.env.BIGCOMMERCE_STOREFRONT_API_TOKEN = 'placeholder-storefront-token'
process.env.BIGCOMMERCE_STORE_API_URL = 'https://store.example'
process.env.BIGCOMMERCE_STORE_API_TOKEN = 'placeholder-store-api-token'
process.env.BIGCOMMERCE_STORE_API_CLIENT_ID = 'placeholder-store-api-client-id'

// Next resolves @framework from tsconfig paths. withCommerceConfig points
// those paths at framework/<provider> before the page is compiled.
const aliases = [
  ['@framework/', 'framework/bigcommerce/'],
  ['@commerce/', 'framework/commerce/'],
]

function aliasedPath(request) {
  for (const [prefix, target] of aliases) {
    if (request.startsWith(prefix)) {
      return path.join(root, target + request.slice(prefix.length))
    }
  }
  if (request === '@framework') return path.join(root, 'framework/bigcommerce')
  if (request === '@commerce') return path.join(root, 'framework/commerce')
  return null
}

const compilerOptions = {
  module: ts.ModuleKind.CommonJS,
  target: ts.ScriptTarget.ES2019,
  esModuleInterop: true,
  jsx: ts.JsxEmit.React,
  strict: false,
}

function compileTypeScript(module, filename) {
  const source = fs.readFileSync(filename, 'utf8')
  const { outputText } = ts.transpileModule(source, {
    compilerOptions,
    fileName: filename,
  })
  module._compile(outputText, filename)
}

require.extensions['.ts'] = compileTypeScript
require.extensions['.tsx'] = compileTypeScript

const resolveFilename = Module._resolveFilename
Module._resolveFilename = function (request, parent, isMain, options) {
  const aliased = aliasedPath(request)
  if (aliased || request.startsWith('.') || path.isAbsolute(request)) {
    const base = aliased
      ? aliased
      : path.resolve(path.dirname(parent.filename), request)
    const candidates = [
      base,
      `${base}.ts`,
      `${base}.tsx`,
      `${base}.js`,
      path.join(base, 'index.ts'),
      path.join(base, 'index.tsx'),
      path.join(base, 'index.js'),
    ]
    for (const candidate of candidates) {
      if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
        return resolveFilename.call(this, candidate, parent, isMain, options)
      }
    }
  }
  return resolveFilename.call(this, request, parent, isMain, options)
}

const { apiResolver } = require('next/dist/next-server/server/api-utils')
const pageModule = require(path.join(
  root,
  'pages/api/bigcommerce/customers/logout.ts'
))

const ATTACKER_HOST = 'attacker.example'

// Values that start with a slash, so the logout check accepts them, and that
// the WHATWG URL parser resolves to another host. Included as both the
// characters a browser would percent-encode and, for the protocol-relative
// form, the raw query the attack link uses.
const offSitePayloads = [
  ['protocol-relative URL', `//${ATTACKER_HOST}/login`],
  ['three-slash protocol-relative URL', `///${ATTACKER_HOST}/login`],
  ['slash then backslash', `/\\${ATTACKER_HOST}/login`],
  ['slash then two backslashes', `/\\\\${ATTACKER_HOST}/login`],
  ['slash, backslash, slash', `/\\/${ATTACKER_HOST}/login`],
  ['backslash before a scheme', `/\\https://${ATTACKER_HOST}/login`],
  ['tab between slashes', `/\t/${ATTACKER_HOST}/login`],
]

let server
let storeOrigin

function leavesStore(location, origin) {
  if (location == null || location === '') return false
  const values = Array.isArray(location) ? location : [location]
  const store = new URL(origin)
  return values.some((value) => {
    let resolved
    try {
      resolved = new URL(value, origin)
    } catch {
      return true
    }
    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
      return true
    }
    return resolved.host !== store.host
  })
}

function responseText(result) {
  return `status=${result.status} location=${JSON.stringify(
    result.location
  )} set-cookie=${JSON.stringify(result.setCookie)} body=${JSON.stringify(
    result.body
  )}`
}

function requestLogout(requestPath) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: server.address().port,
        path: requestPath,
        method: 'GET',
      },
      (res) => {
        const chunks = []
        res.on('data', (chunk) => chunks.push(chunk))
        res.on('end', () => {
          resolve({
            status: res.statusCode,
            location: res.headers.location,
            setCookie: res.headers['set-cookie'] || null,
            body: Buffer.concat(chunks).toString('utf8'),
          })
        })
      }
    )
    req.on('error', reject)
    req.end()
  })
}

before(async () => {
  server = http.createServer((req, res) => {
    // Same query parse Next.js 10 applies before the API route runs.
    const parsedUrl = parseUrl(req.url, true)
    apiResolver(
      req,
      res,
      parsedUrl.query,
      pageModule,
      {
        previewModeId: 'placeholder-preview-mode-id',
        previewModeEncryptionKey: 'placeholder-preview-encryption-key',
        previewModeSigningKey: 'placeholder-preview-signing-key',
      },
      true
    ).catch((error) => {
      if (!res.writableEnded) {
        res.statusCode = 500
        res.end(error && error.stack ? error.stack : String(error))
      }
    })
  })
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  storeOrigin = `http://127.0.0.1:${server.address().port}`
})

after(async () => {
  if (!server) return
  await new Promise((resolve, reject) => {
    server.close((error) => (error ? reject(error) : resolve()))
  })
})

for (const [name, value] of offSitePayloads) {
  test(`customer logout does not send the browser to another host for a ${name}`, async () => {
    const result = await requestLogout(
      `/api/bigcommerce/customers/logout?redirect_to=${encodeURIComponent(
        value
      )}`
    )
    assert.equal(
      leavesStore(result.location, storeOrigin),
      false,
      `redirect_to ${JSON.stringify(
        value
      )} navigated off the store. ${responseText(result)}`
    )
  })
}

test('customer logout does not send the browser to another host for a raw protocol-relative query', async () => {
  const result = await requestLogout(
    `/api/bigcommerce/customers/logout?redirect_to=//${ATTACKER_HOST}/login`
  )
  assert.equal(
    leavesStore(result.location, storeOrigin),
    false,
    `raw protocol-relative redirect_to navigated off the store. ${responseText(
      result
    )}`
  )
})

test('customer logout does not follow an absolute URL supplied as redirect_to', async () => {
  const result = await requestLogout(
    `/api/bigcommerce/customers/logout?redirect_to=${encodeURIComponent(
      `https://${ATTACKER_HOST}/login`
    )}`
  )
  assert.equal(
    leavesStore(result.location, storeOrigin),
    false,
    responseText(result)
  )
})

test('customer logout does not follow a backslash-only absolute URL', async () => {
  const result = await requestLogout(
    `/api/bigcommerce/customers/logout?redirect_to=${encodeURIComponent(
      `\\\\${ATTACKER_HOST}/login`
    )}`
  )
  assert.equal(
    leavesStore(result.location, storeOrigin),
    false,
    responseText(result)
  )
})

test('customer logout does not follow a javascript URL', async () => {
  const result = await requestLogout(
    `/api/bigcommerce/customers/logout?redirect_to=${encodeURIComponent(
      'javascript:alert(1)'
    )}`
  )
  assert.equal(
    leavesStore(result.location, storeOrigin),
    false,
    responseText(result)
  )
})

test('customer logout keeps a same-origin path on the store host', async () => {
  for (const value of ['/', '/account']) {
    const result = await requestLogout(
      `/api/bigcommerce/customers/logout?redirect_to=${encodeURIComponent(
        value
      )}`
    )
    assert.equal(
      leavesStore(result.location, storeOrigin),
      false,
      responseText(result)
    )
  }
})

test('customer logout ignores a repeated redirect_to instead of using an off-site value', async () => {
  const result = await requestLogout(
    `/api/bigcommerce/customers/logout?redirect_to=${encodeURIComponent(
      `//${ATTACKER_HOST}/login`
    )}&redirect_to=${encodeURIComponent('/')}`
  )
  assert.equal(
    leavesStore(result.location, storeOrigin),
    false,
    responseText(result)
  )
})

test('customer logout without redirect_to stays on the store', async () => {
  const result = await requestLogout('/api/bigcommerce/customers/logout')
  assert.equal(
    leavesStore(result.location, storeOrigin),
    false,
    responseText(result)
  )
})
