/**
 * Login CSRF on the BigCommerce customer login and signup routes.
 *
 * A cross-site document form (application/x-www-form-urlencoded, no custom
 * header) must not leave the browser authenticated as the account whose
 * credentials were posted, and signup must not create that account first.
 *
 * These assertions fail while the vulnerability is present.
 */
const assert = require('assert')
const fs = require('fs')
const http = require('http')
const net = require('net')
const path = require('path')
const Module = require('module')
const ts = require('typescript')

const root = path.resolve(__dirname, '..')
const SESSION_COOKIE = 'SHOP_TOKEN'
const SESSION_VALUE = 'placeholder-shop-token'
const UPSTREAM_COOKIE =
  SESSION_COOKIE +
  '=' +
  SESSION_VALUE +
  '; Path=/; HttpOnly; Secure; SameSite=None'

process.env.NODE_ENV = 'production'
process.env.COMMERCE_PROVIDER = 'bigcommerce'
process.env.BIGCOMMERCE_STOREFRONT_API_TOKEN = 'placeholder-storefront-token'
process.env.BIGCOMMERCE_STORE_API_TOKEN = 'placeholder-store-api-token'
process.env.BIGCOMMERCE_STORE_API_CLIENT_ID = 'placeholder-store-api-client-id'
process.env.BIGCOMMERCE_CHANNEL_ID = '1'

const ATTACKER_EMAIL = 'attacker@example.test'
const ATTACKER_PASSWORD = 'placeholder-password'

function installTypeScriptResolver() {
  const origResolve = Module._resolveFilename
  Module._resolveFilename = function (request, parent, isMain, options) {
    let target = request
    if (request === '@commerce' || request.startsWith('@commerce/')) {
      target = path.join(
        root,
        'framework/commerce',
        request.slice('@commerce'.length)
      )
    } else if (request === '@framework' || request.startsWith('@framework/')) {
      target = path.join(
        root,
        'framework/bigcommerce',
        request.slice('@framework'.length)
      )
    }
    const fromTs = parent && parent.filename && parent.filename.endsWith('.ts')
    if (target !== request || fromTs) {
      const base =
        target !== request
          ? target
          : path.resolve(path.dirname(parent.filename), target)
      const candidates = [
        base,
        base + '.ts',
        base + '.tsx',
        path.join(base, 'index.ts'),
        path.join(base, 'index.tsx'),
      ]
      for (const candidate of candidates) {
        if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
          return candidate
        }
      }
    }
    return origResolve.call(this, request, parent, isMain, options)
  }

  function compile(module, filename) {
    const source = fs.readFileSync(filename, 'utf8')
    const { outputText } = ts.transpileModule(source, {
      compilerOptions: {
        module: ts.ModuleKind.CommonJS,
        target: ts.ScriptTarget.ES2019,
        esModuleInterop: true,
        jsx: ts.JsxEmit.React,
      },
      fileName: filename,
    })
    module._compile(outputText, filename)
  }
  require.extensions['.ts'] = compile
  require.extensions['.tsx'] = compile
}

function listen(server) {
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve(server.address().port))
  })
}

function startUpstream() {
  const seen = []
  const customer = {
    entityId: 21,
    firstName: 'Alex',
    lastName: 'Attacker',
    email: ATTACKER_EMAIL,
    company: '',
    customerGroupId: 0,
    notes: '',
    phone: '',
    addressCount: 0,
    attributeCount: 0,
    storeCredit: { value: 0, currencyCode: 'USD' },
  }
  const server = http.createServer((req, res) => {
    const chunks = []
    req.on('data', (chunk) => chunks.push(chunk))
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8')
      seen.push({
        method: req.method,
        url: req.url,
        body: raw,
        cookie: req.headers.cookie || '',
      })
      if (req.url.startsWith('/graphql')) {
        const payload = JSON.parse(raw || '{}')
        const query = String(payload.query || '')
        if (query.includes('login(')) {
          res.writeHead(200, {
            'Content-Type': 'application/json',
            'Set-Cookie': UPSTREAM_COOKIE,
          })
          res.end(JSON.stringify({ data: { login: { result: 'success' } } }))
          return
        }
        const authed = (req.headers.cookie || '').includes(
          SESSION_COOKIE + '=' + SESSION_VALUE
        )
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(
          JSON.stringify({
            data: { customer: authed ? customer : null },
          })
        )
        return
      }
      if (req.url.startsWith('/v3/customers')) {
        res.writeHead(200, { 'Content-Type': 'application/json' })
        res.end(JSON.stringify({ data: [{ id: 21 }] }))
        return
      }
      res.writeHead(404, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({ data: null }))
    })
  })
  return { server, seen }
}

const { apiResolver } = require('next/dist/next-server/server/api-utils')

function invoke(handler, { method, url, headers, body }) {
  return new Promise((resolve, reject) => {
    const socket = new net.Socket()
    const req = new http.IncomingMessage(socket)
    req.method = method
    req.url = url
    const payload = Buffer.from(body || '')
    req.headers = Object.assign(
      {
        host: 'store.example',
        'content-length': String(payload.length),
      },
      headers
    )
    req.push(payload)
    req.push(null)

    const res = new http.ServerResponse(req)
    const chunks = []
    res.write = function (chunk, encoding, callback) {
      if (chunk) chunks.push(Buffer.from(chunk))
      if (typeof encoding === 'function') encoding()
      else if (typeof callback === 'function') callback()
      return true
    }
    res.end = function (chunk, encoding, callback) {
      if (chunk) chunks.push(Buffer.from(chunk))
      if (typeof encoding === 'function') encoding()
      else if (typeof callback === 'function') callback()
      res.finished = true
      res.headersSent = true
      res.emit('finish')
      return res
    }

    apiResolver(
      req,
      res,
      {},
      handler,
      {
        previewModeId: 'id',
        previewModeEncryptionKey: '0123456789abcdef',
        previewModeSigningKey: '0123456789abcdef',
      },
      true
    )
      .then(() => {
        resolve({
          status: res.statusCode,
          headers: res.getHeaders(),
          body: Buffer.concat(chunks).toString('utf8'),
        })
      })
      .catch(reject)
  })
}

function cookieJar(headers) {
  const raw = headers['set-cookie']
  const lines = raw == null ? [] : Array.isArray(raw) ? raw : [String(raw)]
  const jar = {}
  for (const line of lines) {
    const pair = String(line).split(';')[0]
    const eq = pair.indexOf('=')
    if (eq === -1) continue
    jar[pair.slice(0, eq).trim()] = pair.slice(eq + 1).trim()
  }
  return jar
}

function cookieHeader(jar) {
  return Object.entries(jar)
    .map(([name, value]) => name + '=' + value)
    .join('; ')
}

function crossSiteFormHeaders() {
  return {
    origin: 'https://evil.example',
    referer: 'https://evil.example/trap.html',
    'sec-fetch-site': 'cross-site',
    'sec-fetch-mode': 'navigate',
    'sec-fetch-dest': 'document',
    'content-type': 'application/x-www-form-urlencoded',
  }
}

async function authenticatedCustomer(customersHandler, jar) {
  const header = cookieHeader(jar)
  const response = await invoke(customersHandler, {
    method: 'GET',
    url: '/api/bigcommerce/customers',
    headers: header ? { cookie: header } : {},
    body: '',
  })
  const parsed = JSON.parse(response.body || 'null')
  return parsed && parsed.data && parsed.data.customer
}

async function main() {
  const { server, seen } = startUpstream()
  const port = await listen(server)
  const origin = 'http://127.0.0.1:' + port
  process.env.BIGCOMMERCE_STOREFRONT_API_URL = origin + '/graphql'
  process.env.BIGCOMMERCE_STORE_API_URL = origin

  installTypeScriptResolver()
  const loginPage = require('../pages/api/bigcommerce/customers/login')
  const signupPage = require('../pages/api/bigcommerce/customers/signup')
  const customersPage = require('../pages/api/bigcommerce/customers/index')
  const loginHandler = loginPage.default || loginPage
  const signupHandler = signupPage.default || signupPage
  const customersHandler = customersPage.default || customersPage

  const failures = []
  async function test(name, fn) {
    const before = seen.length
    try {
      await fn()
      console.log('PASS ' + name)
    } catch (error) {
      failures.push(name)
      console.error('FAIL ' + name)
      console.error(error && error.stack ? error.stack : error)
    } finally {
      seen.splice(before)
    }
  }

  for (const nodeEnv of ['production', 'development']) {
    await test(
      'cross-site form login does not authenticate the victim (' +
        nodeEnv +
        ')',
      async () => {
        process.env.NODE_ENV = nodeEnv
        const response = await invoke(loginHandler, {
          method: 'POST',
          url: '/api/bigcommerce/customers/login',
          headers: crossSiteFormHeaders(),
          body:
            'email=' +
            encodeURIComponent(ATTACKER_EMAIL) +
            '&password=' +
            encodeURIComponent(ATTACKER_PASSWORD),
        })
        const jar = cookieJar(response.headers)
        const customer = await authenticatedCustomer(customersHandler, jar)
        assert.ok(
          !customer,
          'cross-site form left the browser signed in as ' +
            JSON.stringify(customer && customer.email)
        )
      }
    )
  }

  await test('cross-site form signup does not create an account or sign the victim in', async () => {
    process.env.NODE_ENV = 'production'
    const before = seen.length
    const response = await invoke(signupHandler, {
      method: 'POST',
      url: '/api/bigcommerce/customers/signup',
      headers: crossSiteFormHeaders(),
      body: new URLSearchParams({
        firstName: 'Alex',
        lastName: 'Attacker',
        email: ATTACKER_EMAIL,
        password: ATTACKER_PASSWORD,
      }).toString(),
    })
    const created = seen
      .slice(before)
      .some(
        (call) => call.method === 'POST' && call.url.startsWith('/v3/customers')
      )
    assert.strictEqual(
      created,
      false,
      'signup created a customer before refusing the cross-site form'
    )
    const customer = await authenticatedCustomer(
      customersHandler,
      cookieJar(response.headers)
    )
    assert.ok(!customer, 'cross-site signup signed the victim in')
  })

  server.close()
  if (failures.length) {
    console.error(failures.length + ' test(s) failed')
    process.exit(1)
  }
  console.log('all tests passed')
}

main().catch((error) => {
  console.error(error)
  process.exit(1)
})
