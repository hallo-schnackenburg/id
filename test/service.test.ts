import { describe, expect, it } from 'vitest'
import { handle } from '../src/index.js'
import { TOKEN_TTL } from '../src/ttl.js'
import { jwksOf, loadKeys, verify } from '../src/tokens.js'
import { codeOf, cookieHeader, cookiesOf, fakeMailer, get, key, makeEnv, post, signIn, tokenOf } from './support.js'

const ISSUER = 'https://id.schnackenburg.de'
const NOW = 1_800_000_000_000

describe('asking for a link', () => {
  it('sends the link to the address, in German, and says so', async () => {
    const env = makeEnv()
    const mailer = fakeMailer()
    const response = await handle(post('/login', { email: ' Anna@Example.de ' }), env, { mailer })
    expect(response.status).toBe(200)
    expect(await response.text()).toContain('Link gesendet')
    expect(mailer.sent).toHaveLength(1)
    expect(mailer.sent[0]).toMatchObject({ to: 'anna@example.de', subject: 'Anmeldung bei Schnackenburg' })
    expect(mailer.sent[0].text).toContain(`${ISSUER}/verify?token=`)
  })

  it('puts the place to return to into the link, only when it is an allowed one', async () => {
    const env = makeEnv()
    const mailer = fakeMailer()
    await handle(post('/login', { email: 'a@example.de', return: 'https://fotos.schnackenburg.de/mein/' }), env, { mailer })
    await handle(post('/login', { email: 'b@example.de', return: 'https://evil.example/' }), env, { mailer })
    expect(decodeURIComponent(mailer.sent[0].text)).toContain('return=https://fotos.schnackenburg.de/mein/')
    expect(mailer.sent[1].text).not.toContain('return=')
  })

  it('refuses an address that is none', async () => {
    const mailer = fakeMailer()
    const response = await handle(post('/login', { email: 'nope' }), makeEnv(), { mailer })
    expect(response.status).toBe(400)
    expect(mailer.sent).toHaveLength(0)
  })

  it('refuses a POST from another site', async () => {
    const mailer = fakeMailer()
    const response = await handle(post('/login', { email: 'a@example.de' }, { origin: 'https://evil.example' }), makeEnv(), { mailer })
    expect(response.status).toBe(403)
    expect(mailer.sent).toHaveLength(0)
  })

  it('lets in only the addresses that are allowed, when there is a list', async () => {
    const env = makeEnv({ ALLOWED_EMAIL_DOMAINS: 'schnackenburg.de', ALLOWED_EMAILS: 'gast@example.de' })
    const mailer = fakeMailer()
    expect((await handle(post('/login', { email: 'anna@schnackenburg.de' }), env, { mailer })).status).toBe(200)
    expect((await handle(post('/login', { email: 'gast@example.de' }), env, { mailer })).status).toBe(200)
    expect((await handle(post('/login', { email: 'x@example.de' }), env, { mailer })).status).toBe(403)
    expect((await handle(post('/login', { email: 'x@schnackenburg.de.example.de' }), env, { mailer })).status).toBe(403)
    expect(mailer.sent).toHaveLength(2)
  })

  it('locally names itself as the request does, so that a phone in the network can use it; never in production', async () => {
    const local = makeEnv({ ENVIRONMENT: 'development' })
    const phone = 'http://192.168.1.20:8790'
    const sent = await handle(new Request(`${phone}/login`, { method: 'POST', headers: { origin: phone }, body: new URLSearchParams({ email: 'a@example.de' }) }), local, { now: () => NOW })
    expect(sent.status).toBe(200)
    expect(await sent.text()).toContain(`${phone}/verify?token=`)
    // a page of the same network may ask who is signed in
    const asked = await handle(new Request(`${phone}/session`, { headers: { origin: 'http://192.168.1.20:4001' } }), local, { now: () => NOW })
    expect(asked.headers.get('access-control-allow-origin')).toBe('http://192.168.1.20:4001')
    // the cookies of the phone are for the address of the machine: it does not know the name of the service
    const domains = async (from: string) => {
      const page = await (await handle(new Request(`${from}/login`, { method: 'POST', headers: { origin: from }, body: new URLSearchParams({ email: 'anna@example.de' }) }), named, { now: () => NOW })).text()
      const link = page.match(/href="([^"]*\/verify\?token=[^"]*)"/)![1].replace(/&amp;/g, '&')
      const answer = await handle(new Request(link), named, { now: () => NOW })
      const set = [...answer.headers.getSetCookie(), ...(await handle(new Request(`${from}/logout`, { method: 'POST', headers: { origin: from } }), named, { now: () => NOW })).headers.getSetCookie()]
      return new Set(set.filter((c) => c.startsWith('id_token=')).map((c) => c.match(/Domain=([^;]*)/)?.[1]))
    }
    const named = makeEnv({ ENVIRONMENT: 'development', ISSUER: 'http://id.schnackenburg.localhost', COOKIE_DOMAIN: '.schnackenburg.localhost', ALLOWED_ORIGINS: 'http://*.schnackenburg.localhost' })
    expect(await domains(phone)).toEqual(new Set([undefined]))
    expect(await domains('http://id.schnackenburg.localhost')).toEqual(new Set(['.schnackenburg.localhost']))
    // the tokens keep the configured issuer
    const jar = cookiesOf(await signIn(local, {}, 'anna@example.de'))
    expect(await verify(jar.id_token, jwksOf(await loadKeys(key)), ISSUER)).not.toBeNull()
    // in production the configured address counts, and a page of the network is no allowed origin
    const production = makeEnv()
    const shown = await handle(new Request(`${phone}/login`, { method: 'POST', headers: { origin: phone }, body: new URLSearchParams({ email: 'a@example.de' }) }), production, { now: () => NOW, mailer: fakeMailer() })
    expect(shown.status).toBe(403)
    const blocked = await handle(new Request(`${ISSUER}/session`, { headers: { origin: 'http://192.168.1.20:4001' } }), production, { now: () => NOW })
    expect(blocked.headers.get('access-control-allow-origin')).toBeNull()
  })

  it('does not limit the links locally', async () => {
    const env = makeEnv({ ENVIRONMENT: 'development' })
    const statuses = []
    for (let i = 0; i < 40; i++) statuses.push((await handle(post('/login', { email: 'a@example.de' }), env, { now: () => NOW })).status)
    expect(new Set(statuses)).toEqual(new Set([200]))
  })

  it('limits the links for one address', async () => {
    const env = makeEnv()
    const mailer = fakeMailer()
    const statuses = []
    for (let i = 0; i < 7; i++) statuses.push((await handle(post('/login', { email: 'a@example.de' }), env, { mailer, now: () => NOW })).status)
    expect(statuses).toEqual([200, 200, 200, 200, 200, 429, 429])
    expect(mailer.sent).toHaveLength(5)
    // An hour later it works again.
    expect((await handle(post('/login', { email: 'a@example.de' }), env, { mailer, now: () => NOW + 61 * 60_000 })).status).toBe(200)
  })

  it('says so when the mail could not be sent', async () => {
    const mailer = fakeMailer()
    mailer.fail = true
    expect((await handle(post('/login', { email: 'a@example.de' }), makeEnv(), { mailer })).status).toBe(502)
  })

  it('sends nothing without a mail provider, except in development, where the link and the code are on the page', async () => {
    expect((await handle(post('/login', { email: 'a@example.de' }), makeEnv(), {})).status).toBe(502)
    const env = makeEnv({ ENVIRONMENT: 'development' })
    const html = await (await handle(post('/login', { email: 'a@example.de' }), env, {})).text()
    expect(html).toContain(`${ISSUER}/verify?token=`)
    // the code on the page signs in
    const code = html.match(/<p>(\d{6})<\/p>/)![1]
    const ticket = html.match(/name="ticket" value="([^"]+)"/)![1]
    expect((await handle(post('/code', { ticket, code }), env, {})).status).toBe(303)
  })

  it('never shows the link or the code on the page when a mail goes out', async () => {
    const mailer = fakeMailer()
    const response = await handle(post('/login', { email: 'a@example.de' }), makeEnv({ ENVIRONMENT: 'development' }), { mailer })
    const html = await response.text()
    expect(html).not.toContain('/verify')
    expect(html).not.toContain(codeOf(mailer.sent[0]))
  })
})

describe('using the link', () => {
  it('does not use it up when it is opened (a mail program may look at it in advance)', async () => {
    const env = makeEnv()
    const mailer = fakeMailer()
    await handle(post('/login', { email: 'a@example.de' }), env, { mailer })
    const token = tokenOf(mailer.sent[0])
    for (let i = 0; i < 3; i++) expect((await handle(get(`/verify?token=${token}`), env)).status).toBe(200)
    expect((await handle(post('/verify', { token }), env)).status).toBe(303)
  })

  it('sends the form of the page by itself, with the one script the page may carry', async () => {
    const response = await handle(get('/verify?token=abc'), makeEnv())
    const html = await response.text()
    const nonce = html.match(/<script nonce="([^"]+)">[\s\S]*history\.replaceState\(null, '', '\/'\); document\.forms\[0\]\.querySelector\('button'\)\.setAttribute\('aria-busy', 'true'\); document\.forms\[0\]\.submit\(\)<\/script>/)?.[1]
    expect(nonce).toBeTruthy()
    expect(response.headers.get('content-security-policy')).toContain(`script-src 'nonce-${nonce}'`)
    expect(html).toContain('<button class="button button--xl button--block" type="submit">')
    // Every response has a nonce of its own.
    const other = (await (await handle(get('/verify?token=abc'), makeEnv())).text()).match(/nonce="([^"]+)"/)?.[1]
    expect(other).not.toBe(nonce)
  })

  it('signs in once: two cookies, a token the sites can check, back to where the person came from', async () => {
    const env = makeEnv()
    const unnamed = await signIn(env, { now: () => NOW }, 'a@example.de', { return: 'https://fotos.schnackenburg.de/mein/' }, { unnamed: true })
    expect(unnamed.status).toBe(303)
    // Nobody without a name goes on before choosing one, and has no token until then; the place to return to is kept.
    expect(unnamed.headers.get('location')).toBe(`${ISSUER}/handle?return=${encodeURIComponent('https://fotos.schnackenburg.de/mein/')}`)
    expect(Object.keys(cookiesOf(unnamed))).toEqual(['id_session'])
    const response = await signIn(env, { now: () => NOW }, 'a@example.de', { return: 'https://fotos.schnackenburg.de/mein/' })
    expect(response.status).toBe(303)
    expect(response.headers.get('location')).toBe('https://fotos.schnackenburg.de/mein/')
    const lines = response.headers.getSetCookie()
    const session = lines.find((l) => l.startsWith('id_session='))!
    const token = lines.find((l) => l.startsWith('id_token='))!
    expect(session).toContain('HttpOnly')
    expect(session).not.toContain('Domain')
    expect(token).toContain('Domain=.schnackenburg.de')
    expect(token).toContain('HttpOnly')
    expect(token).toContain('Secure')
    expect(token).toContain(`Max-Age=${TOKEN_TTL}`)
    const claims = await verify(cookiesOf(response).id_token, jwksOf(await loadKeys(key)), ISSUER, NOW)
    expect(claims?.sub).toMatch(/^[0-7][0-9a-hjkmnp-tv-z]{25}$/)
  })

  it('does not put the address into the token', async () => {
    const response = await signIn(makeEnv(), {}, 'anna@example.de')
    expect(Buffer.from(cookiesOf(response).id_token.split('.')[1], 'base64url').toString()).not.toContain('example.de')
  })

  it('goes back to the service itself without a place to return to, or with one that is not allowed', async () => {
    const named = makeEnv()
    await named.DB.prepare('INSERT INTO accounts (id, email, handle, created_at) VALUES (?, ?, ?, ?)').bind('01aaaaaaaaaaaaaaaaaaaaaaaa', 'a@example.de', 'anna', 0).run()
    await named.DB.prepare('INSERT INTO profiles (account_id, name, updated_at) VALUES (?, ?, ?)').bind('01aaaaaaaaaaaaaaaaaaaaaaaa', 'Anna Müller', 0).run()
    expect((await signIn(named, {}, 'a@example.de')).headers.get('location')).toBe(`${ISSUER}/`)
    expect((await signIn(named, {}, 'a@example.de', { return: 'https://fotos.schnackenburg.de/x/' })).headers.get('location')).toBe('https://fotos.schnackenburg.de/x/')
    const env = makeEnv()
    const mailer = fakeMailer()
    await handle(post('/login', { email: 'a@example.de' }), env, { mailer })
    const response = await handle(post('/verify', { token: tokenOf(mailer.sent[0]), return: 'https://evil.example/' }), env)
    expect(response.headers.get('location')).toBe(`${ISSUER}/handle`)
  })

  it('can be used once', async () => {
    const env = makeEnv()
    const mailer = fakeMailer()
    await handle(post('/login', { email: 'a@example.de' }), env, { mailer })
    const token = tokenOf(mailer.sent[0])
    expect((await handle(post('/verify', { token }), env)).status).toBe(303)
    expect((await handle(post('/verify', { token }), env)).status).toBe(400)
  })

  it('expires after a quarter of an hour', async () => {
    const env = makeEnv()
    const mailer = fakeMailer()
    await handle(post('/login', { email: 'a@example.de' }), env, { mailer, now: () => NOW })
    const token = tokenOf(mailer.sent[0])
    expect((await handle(post('/verify', { token }), env, { now: () => NOW + 16 * 60_000 })).status).toBe(400)
    expect((await handle(post('/verify', { token }), env, { now: () => NOW + 14 * 60_000 })).status).toBe(303)
  })

  it('refuses a made-up link and a POST from another site', async () => {
    const env = makeEnv()
    expect((await handle(post('/verify', { token: 'made-up' }), env)).status).toBe(400)
    expect((await handle(post('/verify', { token: 'x' }, { origin: 'https://evil.example' }), env)).status).toBe(403)
  })

  it('makes one account per address, whatever the case', async () => {
    const env = makeEnv()
    const first = await verify(cookiesOf(await signIn(env, {}, 'anna@example.de')).id_token, jwksOf(await loadKeys(key)), ISSUER)
    const second = await verify(cookiesOf(await signIn(env, {}, 'ANNA@example.de')).id_token, jwksOf(await loadKeys(key)), ISSUER)
    const other = await verify(cookiesOf(await signIn(env, {}, 'bert@example.de')).id_token, jwksOf(await loadKeys(key)), ISSUER)
    expect(second?.sub).toBe(first?.sub)
    expect(other?.sub).not.toBe(first?.sub)
  })
})

describe('the session', () => {
  it('renews the token for a site of the domain, which may read the answer', async () => {
    const env = makeEnv()
    const jar = cookiesOf(await signIn(env, { now: () => NOW }))
    const response = await handle(get('/session', { origin: 'https://fotos.schnackenburg.de', cookie: cookieHeader({ id_session: jar.id_session }) }), env, { now: () => NOW + 2 * 3600_000 })
    expect(response.status).toBe(200)
    expect(response.headers.get('access-control-allow-origin')).toBe('https://fotos.schnackenburg.de')
    expect(response.headers.get('access-control-allow-credentials')).toBe('true')
    const renewed = cookiesOf(response).id_token
    expect(await verify(renewed, jwksOf(await loadKeys(key)), ISSUER, NOW + 2 * 3600_000)).not.toBeNull()
    expect((await response.json()).sub).toBeTruthy()
  })

  it('says 401 without a session, and takes the token cookie away', async () => {
    const response = await handle(get('/session', { origin: 'https://fotos.schnackenburg.de' }), makeEnv())
    expect(response.status).toBe(401)
    expect(response.headers.getSetCookie().some((l) => l.startsWith('id_token=;') && l.includes('Max-Age=0'))).toBe(true)
  })

  it('does not answer a site that is not of the domain', async () => {
    const env = makeEnv()
    const jar = cookiesOf(await signIn(env, {}))
    const response = await handle(get('/session', { origin: 'https://evil.example', cookie: cookieHeader({ id_session: jar.id_session }) }), env)
    expect(response.status).toBe(403)
    expect(response.headers.get('access-control-allow-origin')).toBeNull()
  })

  const DAY = 86_400_000

  it('ends after 180 days without use', async () => {
    const env = makeEnv()
    const jar = cookiesOf(await signIn(env, { now: () => NOW }))
    const session = (offset: number) => handle(get('/session', { cookie: cookieHeader({ id_session: jar.id_session }) }), env, { now: () => NOW + offset })
    expect((await session(179 * DAY)).status).toBe(200)
    const other = cookiesOf(await signIn(makeEnv(), { now: () => NOW }))
    expect((await handle(get('/session', { cookie: cookieHeader({ id_session: other.id_session }) }), makeEnv(), { now: () => NOW + 181 * DAY })).status).toBe(401)
  })

  it('lives on with every use, and the cookie is renewed', async () => {
    const env = makeEnv()
    const jar = cookiesOf(await signIn(env, { now: () => NOW }))
    const session = (offset: number) => handle(get('/session', { cookie: cookieHeader({ id_session: jar.id_session }) }), env, { now: () => NOW + offset })
    const first = await session(100 * DAY)
    expect(first.headers.getSetCookie().find((l) => l.startsWith('id_session='))).toContain(`Max-Age=${180 * 86_400}`)
    expect((await session(250 * DAY)).status).toBe(200)
    expect((await session(420 * DAY)).status).toBe(200)
    expect((await session(601 * DAY)).status).toBe(401)
  })

  it('knows the person on the start page', async () => {
    const env = makeEnv()
    const jar = cookiesOf(await signIn(env, {}, 'anna@example.de'))
    const page = await (await handle(get('/', { cookie: cookieHeader({ id_session: jar.id_session }) }), env)).text()
    expect(page).toContain('Anna Test')
    expect(page).toContain('Abmelden')
  })

  it('answers the preflight of an allowed site, and nobody else', async () => {
    const preflight = (origin: string) => handle(new Request(`${ISSUER}/session`, { method: 'OPTIONS', headers: { origin } }), makeEnv())
    expect((await preflight('https://fotos.schnackenburg.de')).status).toBe(204)
    expect((await preflight('https://evil.example')).status).toBe(403)
  })
})

describe('signing out', () => {
  it('deletes the session and both cookies', async () => {
    const env = makeEnv()
    const jar = cookiesOf(await signIn(env, {}))
    const header = cookieHeader({ id_session: jar.id_session })
    const response = await handle(post('/logout', {}, { cookie: header }), env)
    expect(response.status).toBe(303)
    const gone = response.headers.getSetCookie()
    expect(gone.some((l) => l.startsWith('id_session=;') && l.includes('Max-Age=0'))).toBe(true)
    expect(gone.some((l) => l.startsWith('id_token=;') && l.includes('Max-Age=0') && l.includes('Domain=.schnackenburg.de'))).toBe(true)
    expect((await handle(get('/session', { cookie: header }), env)).status).toBe(401)
  })

  it('works for a site of the domain by fetch, and refuses other sites', async () => {
    const env = makeEnv()
    const jar = cookiesOf(await signIn(env, {}))
    const header = cookieHeader({ id_session: jar.id_session })
    const request = (origin: string) => new Request(`${ISSUER}/logout`, { method: 'POST', headers: { origin, cookie: header } })
    expect((await handle(request('https://evil.example'), env)).status).toBe(403)
    const ok = await handle(request('https://fotos.schnackenburg.de'), env)
    expect(ok.status).toBe(204)
    expect(ok.headers.get('access-control-allow-origin')).toBe('https://fotos.schnackenburg.de')
  })
})

describe('the public key', () => {
  it('is published, for everybody', async () => {
    const response = await handle(get('/.well-known/jwks.json'), makeEnv())
    expect(response.status).toBe(200)
    const body = await response.json()
    expect(body.keys).toHaveLength(1)
    expect('d' in body.keys[0]).toBe(false)
  })

  it('belongs to the tokens that are issued', async () => {
    const env = makeEnv()
    const jwks = await (await handle(get('/.well-known/jwks.json'), env)).json()
    expect(await verify(cookiesOf(await signIn(env, {})).id_token, jwks, ISSUER)).not.toBeNull()
  })
})

describe('the rest', () => {
  it('sends robots away and knows no other pages', async () => {
    expect(await (await handle(get('/robots.txt'), makeEnv())).text()).toContain('Disallow: /')
    expect((await handle(get('/nothing'), makeEnv())).status).toBe(404)
  })

  it('puts the place to return to into the form, only an allowed one', async () => {
    const page = (value: string) => handle(get(`/?return=${encodeURIComponent(value)}`), makeEnv()).then((r) => r.text())
    expect(await page('https://fotos.schnackenburg.de/')).toContain('name="return" value="https://fotos.schnackenburg.de/"')
    expect(await page('https://evil.example/')).not.toContain('name="return"')
  })

  it('sends its icon: green in production, yellow on dev, grey on the own machine', async () => {
    const icon = async (environment: string) => {
      const response = await handle(get('/icon.svg'), { ...makeEnv(), ENVIRONMENT: environment })
      expect(response.headers.get('content-type')).toBe('image/svg+xml')
      return response.text()
    }
    expect(await icon('production')).toContain('#94b539')
    expect(await icon('dev')).toContain('#e0a100')
    expect(await icon('development')).toContain('#6b7280')
    expect(await (await handle(get('/'), makeEnv())).text()).toContain('rel="icon" type="image/svg+xml" href="/icon.svg"')
  })

  it('writes no script into any page', async () => {
    const env = makeEnv()
    const response = await handle(get('/'), env)
    expect(await response.text()).not.toContain('<script')
    expect(response.headers.get('content-security-policy')).toContain("default-src 'none'")
    expect(response.headers.get('content-security-policy')).not.toContain('script-src')
    // `no-referrer` would make browsers send `Origin: null` with the forms of this very page, and the origin check would refuse them.
    expect(response.headers.get('referrer-policy')).toBe('same-origin')
  })
})

/** A sign-in that stays without a name, for the tests of the step that asks for it. */
const unnamed = (env: ReturnType<typeof makeEnv>, deps: { now?: () => number }, email = 'anna@example.de') => signIn(env, deps, email, {}, { unnamed: true })

describe('giving a name', () => {
  const as = (jar: Record<string, string>) => ({ cookie: cookieHeader({ id_session: jar.id_session }) })
  const choose = (env: ReturnType<typeof makeEnv>, jar: Record<string, string>, fields: Record<string, string>, now = Date.now()) =>
    handle(post('/handle', fields, as(jar)), env, { now: () => now })
  const claimsOf = async (response: Response, now = Date.now()) => verify(cookiesOf(response).id_token, jwksOf(await loadKeys(key)), ISSUER, now)

  it('is asked of somebody without one, who goes on to where they came from, with a token that carries it', async () => {
    const env = makeEnv()
    const jar = cookiesOf(await unnamed(env, { now: () => NOW }, 'a@example.de'))
    const page = await handle(get('/handle?return=https://fotos.schnackenburg.de/', { cookie: cookieHeader({ id_session: jar.id_session }) }), env)
    expect(await page.text()).toContain('name="name"')
    const response = await choose(env, jar, { name: ' Anna   Müller ', return: 'https://fotos.schnackenburg.de/' }, NOW)
    expect(response.status).toBe(303)
    expect(response.headers.get('location')).toBe('https://fotos.schnackenburg.de/')
    const claims = await claimsOf(response, NOW)
    expect(claims?.name).toBe('Anna Müller')
    // the address of the person's page is made of the name
    expect(claims?.handle).toBe('anna-mueller')
    // And a later sign-in goes straight on.
    expect((await unnamed(env, {}, 'a@example.de')).headers.get('location')).toBe(`${ISSUER}/`)
  })

  it('is not asked twice, and a name that is set stays', async () => {
    const env = makeEnv()
    const jar = cookiesOf(await unnamed(env, { now: () => NOW }, 'a@example.de'))
    await choose(env, jar, { name: 'Anna Müller' }, NOW)
    const again = await claimsOf(await choose(env, jar, { name: 'Other Person' }, NOW), NOW)
    expect(again?.name).toBe('Anna Müller')
    expect(again?.handle).toBe('anna-mueller')
    expect((await handle(get('/handle', as(jar)), env)).status).toBe(303)
  })

  it('numbers the address when somebody has the same name, and refuses what is no name', async () => {
    const env = makeEnv()
    const first = cookiesOf(await unnamed(env, {}, 'a@example.de'))
    const second = cookiesOf(await unnamed(env, {}, 'b@example.de'))
    expect((await choose(env, first, { name: 'Anna Müller' })).status).toBe(303)
    expect((await claimsOf(await choose(env, second, { name: 'anna müller', confirmed: '1' })))?.handle).toBe('anna-mueller-2')
    const third = cookiesOf(await unnamed(env, {}, 'c@example.de'))
    for (const name of ['', 'A', '!!!', '123']) expect((await choose(env, third, { name })).status).toBe(400)
    expect((await choose(env, third, { name: 'Bert Schulz' })).status).toBe(303)
  })

  it('says first when somebody of that name (or nearly) is there already, without their address; going on numbers the address', async () => {
    const env = makeEnv()
    await choose(env, cookiesOf(await unnamed(env, {}, 'ernst@example.de')), { name: 'Ernst von Winterfeld' })
    const second = cookiesOf(await unnamed(env, {}, 'privat@example.de'))
    const hint = await choose(env, second, { name: 'Ernst Winterfeld', return: 'https://fotos.schnackenburg.de/' })
    expect(hint.status).toBe(200)
    const html = await hint.text()
    expect(html).toContain('Es gibt schon „Ernst von Winterfeld“')
    expect(html).not.toContain('ernst@example.de')
    expect(cookiesOf(hint).id_token).toBeUndefined()
    // nothing is made yet: no name, no address
    expect((await handle(get('/session', as(second)), env)).status).toBe(401)
    const on = await choose(env, second, { name: 'Ernst Winterfeld', confirmed: '1', return: 'https://fotos.schnackenburg.de/' })
    expect(on.headers.get('location')).toBe('https://fotos.schnackenburg.de/')
    expect((await claimsOf(on))?.handle).toBe('ernst-winterfeld')
    const third = cookiesOf(await unnamed(env, {}, 'drei@example.de'))
    expect((await claimsOf(await choose(env, third, { name: 'Ernst von Winterfeld', confirmed: '1' })))?.handle).toBe('ernst-von-winterfeld-2')
  })

  it('signs out for the other address, back to the start page, and a name of its own is asked nothing', async () => {
    const env = makeEnv()
    await choose(env, cookiesOf(await unnamed(env, {}, 'sven@example.de')), { name: 'Sven Fuchs' })
    const second = cookiesOf(await unnamed(env, {}, 'privat@example.de'))
    const out = await choose(env, second, { name: 'Swen Fuchs', confirmed: '1', other: '1', return: 'https://fotos.schnackenburg.de/' })
    expect(out.status).toBe(303)
    expect(out.headers.get('location')).toBe(`${ISSUER}/?return=${encodeURIComponent('https://fotos.schnackenburg.de/')}`)
    expect(out.headers.getSetCookie().some((line) => line.startsWith('id_session=;') && line.includes('Max-Age=0'))).toBe(true)
    expect((await choose(env, second, { name: 'Anna Schulz' })).status).toBe(303) // the session is gone: back to the start
    expect((await handle(get('/session', as(second)), env)).status).toBe(401)
    const own = cookiesOf(await unnamed(env, {}, 'anna@example.de'))
    expect((await claimsOf(await choose(env, own, { name: 'Anna Schulz' })))?.handle).toBe('anna-schulz')
  })

  it('does not count as signed in without a name: no answer of /session, the start page asks for the name', async () => {
    const env = makeEnv()
    const jar = cookiesOf(await unnamed(env, { now: () => NOW }, 'a@example.de'))
    const session = await handle(get('/session', { ...as(jar), origin: 'https://fotos.schnackenburg.de' }), env, { now: () => NOW })
    expect(session.status).toBe(401)
    expect(session.headers.getSetCookie().join()).not.toContain('id_token=a')
    const start = await handle(get('/?return=https://fotos.schnackenburg.de/', as(jar)), env, { now: () => NOW })
    expect(start.status).toBe(303)
    expect(start.headers.get('location')).toBe(`${ISSUER}/handle?return=${encodeURIComponent('https://fotos.schnackenburg.de/')}`)
    await choose(env, jar, { name: 'Anna Müller' }, NOW)
    expect((await handle(get('/session', { ...as(jar), origin: 'https://fotos.schnackenburg.de' }), env, { now: () => NOW })).status).toBe(200)
  })

  it('makes the address of an account that has a name but none', async () => {
    const env = makeEnv()
    await env.DB.prepare('INSERT INTO accounts (id, email, created_at) VALUES (?, ?, ?)').bind('01aaaaaaaaaaaaaaaaaaaaaaaa', 'a@example.de', 0).run()
    await env.DB.prepare('INSERT INTO profiles (account_id, name, updated_at) VALUES (?, ?, ?)').bind('01aaaaaaaaaaaaaaaaaaaaaaaa', 'Anna Müller', 0).run()
    const response = await unnamed(env, { now: () => NOW }, 'a@example.de')
    expect(response.headers.get('location')).toBe(`${ISSUER}/handle`)
    expect(Object.keys(cookiesOf(response))).toEqual(['id_session'])
    const claims = await claimsOf(await choose(env, cookiesOf(response), { name: 'Anna Müller' }, NOW), NOW)
    expect(claims?.handle).toBe('anna-mueller')
  })

  it('needs a session, and a form from this service', async () => {
    const env = makeEnv()
    expect((await handle(post('/handle', { name: 'Anna Müller' }), env)).status).toBe(303)
    const jar = cookiesOf(await unnamed(env, {}))
    const foreign = await handle(post('/handle', { name: 'Anna Müller' }, { origin: 'https://evil.example', ...as(jar) }), env)
    expect(foreign.status).toBe(403)
  })

  it('shows up in the answer of /session', async () => {
    const env = makeEnv()
    const jar = cookiesOf(await unnamed(env, {}))
    await choose(env, jar, { name: 'Anna Müller' })
    const answer = (await (await handle(get('/session', as(jar)), env)).json()) as { handle: string; name: string }
    expect(answer.handle).toBe('anna-mueller')
    expect(answer.name).toBe('Anna Müller')
  })

  it('makes the address of the name also for an account that had another one, and one for a name without one', async () => {
    const env = makeEnv()
    await env.DB.prepare('INSERT INTO accounts (id, email, handle, created_at) VALUES (?, ?, ?, ?)').bind('01aaaaaaaaaaaaaaaaaaaaaaaa', 'a@example.de', 'sven', 0).run()
    const response = await unnamed(env, {}, 'a@example.de')
    expect(response.headers.get('location')).toBe(`${ISSUER}/handle`)
    const claims = await claimsOf(await choose(env, cookiesOf(response), { name: 'Sven Fuchs' }))
    expect(claims?.handle).toBe('sven-fuchs')
    expect(claims?.name).toBe('Sven Fuchs')
  })
})

describe('the profile', () => {
  const named = async (env: ReturnType<typeof makeEnv>, now = NOW) => {
    const jar = cookiesOf(await unnamed(env, { now: () => now }, 'a@example.de'))
    await handle(post('/handle', { name: 'Anna Müller' }, { cookie: cookieHeader({ id_session: jar.id_session }) }), env, { now: () => now })
    return { cookie: cookieHeader({ id_session: jar.id_session }) }
  }

  it('changes the name and keeps a phone number, private; the address stays, the token carries the new name', async () => {
    const env = makeEnv()
    const who = await named(env)
    const page = await (await handle(get('/profile', who), env)).text()
    expect(page).toContain('value="Anna Müller"')
    const response = await handle(post('/profile', { name: 'Anna Meier', phone: '+49 5840 123 45' }, who), env)
    expect(response.status).toBe(303)
    const claims = await verify(cookiesOf(response).id_token, jwksOf(await loadKeys(key)), ISSUER, Date.now())
    expect(claims?.name).toBe('Anna Meier')
    expect(claims?.handle).toBe('anna-mueller')
    expect(JSON.stringify(claims)).not.toContain('5840')
    const again = await (await handle(get('/profile', who), env)).text()
    expect(again).toContain('value="+49 5840 123 45"')
    // the phone number is never part of /session
    expect(JSON.stringify(await (await handle(get('/session', who), env)).json())).not.toContain('5840')
  })

  it('refuses a name that is none and a number that is none, and a phone number can be removed', async () => {
    const env = makeEnv()
    const who = await named(env)
    expect((await handle(post('/profile', { name: '', phone: '' }, who), env)).status).toBe(400)
    expect((await handle(post('/profile', { name: 'Anna', phone: '12' }, who), env)).status).toBe(400)
    await handle(post('/profile', { name: 'Anna Müller', phone: '05840 12345' }, who), env)
    await handle(post('/profile', { name: 'Anna Müller', phone: '' }, who), env)
    expect(await (await handle(get('/profile', who), env)).text()).toContain('name="phone" value=""')
  })

  it('needs a session and a form from this service', async () => {
    const env = makeEnv()
    expect((await handle(get('/profile'), env)).status).toBe(303)
    const who = await named(env)
    expect((await handle(post('/profile', { name: 'Anna Müller' }, { origin: 'https://evil.example', ...who }), env)).status).toBe(403)
  })

  it('notes the last visit at most once an hour', async () => {
    const env = makeEnv()
    const who = await named(env, NOW)
    const seen = async () => (await env.DB.prepare('SELECT last_seen_at AS t FROM accounts').first<{ t: number }>())!.t
    expect(await seen()).toBe(NOW)
    await handle(get('/session', who), env, { now: () => NOW + 30 * 60_000 })
    expect(await seen()).toBe(NOW)
    await handle(get('/session', who), env, { now: () => NOW + 61 * 60_000 })
    expect(await seen()).toBe(NOW + 61 * 60_000)
  })
})

describe('the code in the mail', () => {
  /** Asks for a link and keeps the page that follows (it has the ticket). */
  async function ask(env: ReturnType<typeof makeEnv>, deps: { now?: () => number } = {}, fields: Record<string, string> = {}) {
    const mailer = fakeMailer()
    const response = await handle(post('/login', { email: 'a@example.de', ...fields }), env, { mailer, ...deps })
    const html = await response.text()
    return { mail: mailer.sent[0], ticket: html.match(/name="ticket" value="([^"]+)"/)![1], html }
  }
  const enter = (env: ReturnType<typeof makeEnv>, fields: Record<string, string>, now = NOW) => handle(post('/code', fields), env, { now: () => now })

  it('is in the mail beside the link, and the page that follows asks for it', async () => {
    const { mail, html } = await ask(makeEnv())
    expect(mail.text).toMatch(/Anmeldung: \d{6}/)
    expect(html).toContain('autocomplete="one-time-code"')
    expect(html).not.toContain(codeOf(mail))
  })

  it('signs in like the link, with or without spaces, and goes on to where the person came from', async () => {
    const env = makeEnv()
    const { mail, ticket } = await ask(env, { now: () => NOW }, { return: 'https://fotos.schnackenburg.de/mein/' })
    const code = codeOf(mail)
    const response = await enter(env, { ticket, code: `${code.slice(0, 3)} ${code.slice(3)}`, return: 'https://fotos.schnackenburg.de/mein/' })
    expect(response.status).toBe(303)
    expect(response.headers.get('location')).toContain('/handle?return=')
    // no token before the name is chosen
    expect(Object.keys(cookiesOf(response)).sort()).toEqual(['id_session'])
  })

  it('is typed into six boxes, which the server puts together', async () => {
    const env = makeEnv()
    const { mail, ticket, html } = await ask(env, { now: () => NOW })
    expect(html.match(/name="d"/g)).toHaveLength(6)
    const digits = new URLSearchParams([['ticket', ticket], ...codeOf(mail).split('').map((d) => ['d', d])])
    const response = await handle(new Request(`${ISSUER}/code`, { method: 'POST', headers: { origin: ISSUER }, body: digits }), env, { now: () => NOW })
    expect(response.status).toBe(303)
  })

  it('puts the one script of the page (spreading a pasted code over the boxes) under a nonce', async () => {
    const { html } = await ask(makeEnv())
    expect(html).toMatch(/<script nonce="[^"]+">[\s\S]*requestSubmit/)
    expect(html).toContain('if (sent) event.preventDefault()')
  })

  it('uses the link up, and the link the code', async () => {
    const env = makeEnv()
    const first = await ask(env, { now: () => NOW })
    expect((await enter(env, { ticket: first.ticket, code: codeOf(first.mail) })).status).toBe(303)
    expect((await handle(post('/verify', { token: tokenOf(first.mail) }), env, { now: () => NOW })).status).toBe(400)
    const second = await ask(env, { now: () => NOW })
    expect((await handle(post('/verify', { token: tokenOf(second.mail) }), env, { now: () => NOW })).status).toBe(303)
    expect((await enter(env, { ticket: second.ticket, code: codeOf(second.mail) })).status).toBe(400)
  })

  it('is worth nothing without the ticket of the browser that asked', async () => {
    const env = makeEnv()
    const { mail } = await ask(env, { now: () => NOW })
    expect((await enter(env, { ticket: 'x', code: codeOf(mail) })).status).toBe(400)
    expect((await enter(env, { code: codeOf(mail) })).status).toBe(400)
  })

  it('gives up the link after five wrong codes', async () => {
    const env = makeEnv()
    const { mail, ticket } = await ask(env, { now: () => NOW })
    const wrong = codeOf(mail) === '000000' ? '111111' : '000000'
    for (let i = 0; i < 5; i++) expect((await enter(env, { ticket, code: wrong })).status).toBe(400)
    expect((await enter(env, { ticket, code: codeOf(mail) })).status).toBe(400)
    // The link of that mail is not touched by it.
    expect((await handle(post('/verify', { token: tokenOf(mail) }), env, { now: () => NOW })).status).toBe(303)
  })

  it('expires with the link, and says "Falscher Code" without saying more', async () => {
    const env = makeEnv()
    const { mail, ticket } = await ask(env, { now: () => NOW })
    const late = await enter(env, { ticket, code: codeOf(mail) }, NOW + 16 * 60_000)
    expect(late.status).toBe(400)
    expect(await late.text()).toContain('Falscher Code')
  })

  it('refuses a POST from another site', async () => {
    const env = makeEnv()
    const { mail, ticket } = await ask(env, { now: () => NOW })
    expect((await handle(post('/code', { ticket, code: codeOf(mail) }, { origin: 'https://evil.example' }), env, { now: () => NOW })).status).toBe(403)
  })
})

describe('accounts for people without a mail address', () => {
  const env = () => makeEnv({ HELPER_EMAILS: 'helfer@example.de', INVITE_RETURN: 'https://fotos.schnackenburg.de/mein/' })
  const as = async (e: ReturnType<typeof makeEnv>, email: string) => ({ cookie: cookieHeader({ id_session: cookiesOf(await signIn(e, { now: () => NOW }, email)).id_session }) })
  const inviteOf = (html: string) => html.match(/einladung\?token=([A-Za-z0-9_-]+)/)![1]

  it('are for the helpers only', async () => {
    const e = env()
    expect((await handle(get('/helfen'), e)).status).toBe(303)
    expect((await handle(get('/helfen', await as(e, 'anna@example.de')), e)).status).toBe(403)
    expect((await handle(post('/helfen/neu', { name: 'Frau Meier' }, await as(e, 'anna@example.de')), e)).status).toBe(403)
    expect((await handle(get('/helfen', await as(e, 'helfer@example.de')), e)).status).toBe(200)
    expect(await (await handle(get('/', await as(e, 'helfer@example.de')), e)).text()).toContain('href="/helfen"')
    expect(await (await handle(get('/', await as(e, 'anna@example.de')), e)).text()).not.toContain('/helfen')
  })

  it('are made with a name, and come with a link as a QR code (first) and for WhatsApp', async () => {
    const e = env()
    const response = await handle(post('/helfen/neu', { name: ' Frau Meier ' }, await as(e, 'helfer@example.de')), e, { now: () => NOW })
    expect(response.status).toBe(200)
    const html = await response.text()
    expect(html).toContain('Frau Meier')
    expect(html).toContain('<svg')
    expect(html).toContain('https://wa.me/?text=')
    // two tabs without a script, the QR code is the one that is on
    expect(html).toMatch(/<input type="radio" name="way" id="way-qr" checked>.*<label for="way-qr">QR-Code<\/label>/s)
    expect(html).toMatch(/<input type="radio" name="way" id="way-wa">.*<label for="way-wa">WhatsApp<\/label>/s)
    // the one script shows the chip that copies the link; the link itself is not printed
    expect(html).toContain('Link kopieren')
    expect(html).toMatch(/<label for="way-link" hidden>Link<\/label>/)
    expect(html).toMatch(/<script nonce="[^"]+">/)
    expect(html).not.toMatch(/<p class="meta"[^>]*>https?:/)
    expect(html).toContain(encodeURIComponent(`${ISSUER}/einladung?token=${inviteOf(html)}`))
    expect((await handle(post('/helfen/neu', { name: '  ' }, await as(e, 'helfer@example.de')), e)).status).toBe(400)
  })

  it('sign in with the link once, for a year, and go on to the place of the site', async () => {
    const e = env()
    const token = inviteOf(await (await handle(post('/helfen/neu', { name: 'Frau Meier' }, await as(e, 'helfer@example.de')), e, { now: () => NOW })).text())
    // opening it uses nothing up; it shows the name and waits for the click
    for (let i = 0; i < 2; i++) {
      const page = await handle(get(`/einladung?token=${token}`), e, { now: () => NOW })
      expect(page.status).toBe(200)
      const html = await page.text()
      expect(html).toContain('<h1>Frau Meier</h1>')
      expect(html).toContain('Ok, anmelden')
      expect(html).not.toContain('<script')
    }
    expect((await handle(get('/einladung?token=made-up'), e, { now: () => NOW })).status).toBe(400)
    const response = await handle(post('/einladung', { token }), e, { now: () => NOW })
    expect(response.status).toBe(303)
    // the name came with the account: straight on to the site
    expect(response.headers.get('location')).toBe('https://fotos.schnackenburg.de/mein/')
    const claims = await verify(cookiesOf(response).id_token, jwksOf(await loadKeys(key)), ISSUER, NOW)
    expect(claims).toMatchObject({ handle: 'frau-meier' })
    expect(response.headers.getSetCookie().find((l) => l.startsWith('id_session='))).toContain(`Max-Age=${365 * 86_400}`)
    expect((await handle(post('/einladung', { token }), e, { now: () => NOW })).status).toBe(400)
    const jar = cookiesOf(response)
    expect((await handle(get('/session', { cookie: cookieHeader({ id_session: jar.id_session }) }), e, { now: () => NOW + 300 * 86_400_000 })).status).toBe(200)
  })

  it('get their handle from the name: umlauts written out, a number when it is taken, nothing too short', async () => {
    const e = env()
    const helper = await as(e, 'helfer@example.de')
    const handles = []
    for (const [i, name] of ['Klaus Dornblüth', 'Klaus Dornblueth'].entries()) {
      const token = inviteOf(await (await handle(post('/helfen/neu', { name }, helper), e, { now: () => NOW + i })).text())
      const signedIn = await handle(post('/einladung', { token }), e, { now: () => NOW + i })
      handles.push(((await verify(cookiesOf(signedIn).id_token, jwksOf(await loadKeys(key)), ISSUER, NOW + i)) as { handle: string }).handle)
    }
    expect(handles).toEqual(['klaus-dornblueth', 'klaus-dornblueth-2'])
    expect((await handle(post('/helfen/neu', { name: 'Al' }, helper), e)).status).toBe(400)
    expect((await handle(post('/helfen/neu', { name: 'Ein sehr langer Name, der nicht in dreißig Zeichen passt' }, helper), e, { now: () => NOW })).status).toBe(200)
  })

  it('are one account per person: the same name gets another link, and the earlier links stay valid', async () => {
    const e = env()
    const helper = await as(e, 'helfer@example.de')
    const first = inviteOf(await (await handle(post('/helfen/neu', { name: 'Frau Meier' }, helper), e, { now: () => NOW })).text())
    const second = inviteOf(await (await handle(post('/helfen/neu', { name: ' frau meier ' }, helper), e, { now: () => NOW + 1000 })).text())
    expect(second).not.toBe(first)
    const one = cookiesOf(await handle(post('/einladung', { token: first }), e, { now: () => NOW + 2000 }))
    const two = cookiesOf(await handle(post('/einladung', { token: second }), e, { now: () => NOW + 3000 }))
    const claims = async (jar: Record<string, string>) => (await verify(jar.id_token, jwksOf(await loadKeys(key)), ISSUER, NOW + 3000)) as { sub: string; handle: string }
    expect((await claims(one)).sub).toBe((await claims(two)).sub)
    expect((await claims(two)).handle).toBe('frau-meier')
  })

  it('have no address, and are no helpers', async () => {
    const e = env()
    const token = inviteOf(await (await handle(post('/helfen/neu', { name: 'Frau Meier' }, await as(e, 'helfer@example.de')), e, { now: () => NOW })).text())
    const jar = cookiesOf(await handle(post('/einladung', { token }), e, { now: () => NOW }))
    const cookie = cookieHeader({ id_session: jar.id_session })
    const claims = await verify(jar.id_token, jwksOf(await loadKeys(key)), ISSUER, NOW)
    expect(JSON.stringify(claims)).not.toContain('@')
    expect((await handle(get('/helfen', { cookie }), e)).status).toBe(403)
    expect(await (await handle(get('/', { cookie }), e)).text()).toContain('Frau Meier')
  })

  it('have a link that runs out after seven days, and only the accounts of helpers get one', async () => {
    const e = env()
    const helper = await as(e, 'helfer@example.de')
    const token = inviteOf(await (await handle(post('/helfen/neu', { name: 'Frau Meier' }, helper), e, { now: () => NOW })).text())
    expect((await handle(post('/einladung', { token }), e, { now: () => NOW + 8 * 86_400_000 })).status).toBe(400)
    const anna = await as(e, 'anna@example.de')
    const own = (await (await handle(get('/', anna), e)).text())
    expect(own).toContain('Anna Test')
  })

  it('cannot be asked for from another site', async () => {
    const e = env()
    const helper = await as(e, 'helfer@example.de')
    expect((await handle(post('/helfen/neu', { name: 'x' }, { ...helper, origin: 'https://evil.example' }), e)).status).toBe(403)
    expect((await handle(post('/einladung', { token: 'x' }, { origin: 'https://evil.example' }), e)).status).toBe(403)
  })
})

describe('the sign-in of the automated tests', () => {
  const login = (env: ReturnType<typeof makeEnv>, fields: Record<string, string>, headers: Record<string, string> = {}) => handle(post('/test-login', fields, headers), env, { now: () => NOW })

  it('signs in the account of the tests with its name and handle, the same account every time, and goes back', async () => {
    const env = makeEnv({ TEST_LOGIN_PASSWORD: 'geheim' })
    const first = await login(env, { password: 'geheim', return: 'https://fotos.schnackenburg.de/~/testkonto/' })
    expect(first.status).toBe(303)
    expect(first.headers.get('location')).toBe('https://fotos.schnackenburg.de/~/testkonto/')
    expect(Object.keys(cookiesOf(first)).sort()).toEqual(['id_session', 'id_token'])
    const claims = await verify(cookiesOf(first).id_token, jwksOf(await loadKeys(key)), ISSUER, NOW)
    expect(claims).toMatchObject({ handle: 'testkonto', name: 'Testkonto' })
    const again = await verify(cookiesOf(await login(env, { password: 'geheim' })).id_token, jwksOf(await loadKeys(key)), ISSUER, NOW)
    expect(again?.sub).toBe(claims?.sub)
  })

  it('refuses a wrong password and a POST from another site', async () => {
    const env = makeEnv({ TEST_LOGIN_PASSWORD: 'geheim' })
    for (const response of [await login(env, { password: 'falsch' }), await login(env, { password: '' }), await login(env, { password: 'geheim' }, { origin: 'https://fotos.schnackenburg.de' })]) {
      expect(response.status).toBe(403)
      expect(response.headers.getSetCookie()).toEqual([])
    }
  })

  it('does not exist without the password (production)', async () => {
    const response = await login(makeEnv(), { password: '' })
    expect(response.status).toBe(404)
    expect(response.headers.getSetCookie()).toEqual([])
  })
})

// A form that waits for the server shows it at its button (style/STYLE.md, "Warten"), on the pages that carry a script anyway.
describe('waiting for the server', () => {
  it('lets the button of the code page show that the code is being checked, and makes it plain again on the way back', async () => {
    const { sentPage } = await import('../src/pages.js')
    const html = await sentPage('anna@example.de', 'ticket', null).text()
    expect(html).toContain("setAttribute('aria-busy', 'true')")
    expect(html).toContain("addEventListener('pageshow'")
  })

  it('keeps the login page without a script', async () => {
    const html = await (await handle(get('/'), makeEnv())).text()
    expect(html).not.toContain("setAttribute('aria-busy'")
  })
})
