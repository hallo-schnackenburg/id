// The service that signs people in for all the sites of Schnackenburg (id.schnackenburg.de).
//
//   GET  /                         the sign-in form; for somebody who is signed in, who they are and a button to sign out
//   POST /login                    asks for a link by mail (form: email, return)
//   GET  /verify?token=            the page the link opens: a button, nothing is used up yet
//   POST /verify                   uses the link up, signs in, sends the person back to `return` (an address of an allowed origin)
//   POST /code                     the same with the code of the mail, typed in the browser that asked (form: ticket, code, return)
//   GET  /helfen                   for the helpers: accounts for people without a mail address (POST /helfen/neu, POST /helfen/link)
//   GET  /einladung?token=         the link a helper hands out; POST /einladung signs in as that account (a year)
//   GET  /session                  for the other sites (fetch with credentials): who is signed in, and the token cookie is renewed
//   POST /logout                   signs out: the session is deleted, both cookies go
//   GET  /.well-known/jwks.json    the public key the sites check the token with
//   POST /test-login               only in test (TEST_LOGIN_PASSWORD): signs in the account of the automated tests (form: password, return)
//
// Two cookies. `id_session` is the secret of the browser (opaque, 180 days after the last use, HttpOnly) and belongs to this address only. `id_token` is
// a JWT (an hour, HttpOnly) on COOKIE_DOMAIN (.schnackenburg.de), so every site of the domain sees it; the Worker of such a site reads
// it and checks it against the public key. When it has expired the site calls /session, which hands out a new one while the session lives.

import { brevoMailer, loginMail, logMailer, type Mailer } from './mail.js'
import {
  confirmPage, helpPage, sameNamePage, invalidLinkPage, invitePage, loginPage, mailFailedPage, namePage, notAllowedPage, profilePage, sentPage, signedInPage, tooManyPage,
} from './pages.js'
import { qrSvg } from './qr.js'
import {
  accountByEmail, accountById, cleanUp, consumeCode, consumeInvite, consumeLoginToken, createAccount, createInvite, createLoginToken, createSession, deleteSession,
  extendSession, helpedAccount, helpedAccountByName, HELPED_SESSION_TTL, inviteAccount, otherNames, profileOf, recordRequest, requestCounts, saveProfile, sessionAccount, setHandle, touchSeen, SESSION_TTL, LOGIN_TTL, type Account, type D1Database,
} from './store.js'
import { ID_ICONS } from './icons.js'
import { jwksOf, loadKeys, sign, type Keys } from './tokens.js'
import { cookie, handleFromName, handleReserved, similarNames, normalizeEmail, originAllowed, randomCode, randomToken, readCookie, safeReturn, sha256, splitList, ulid } from './util.js'
import { TOKEN_TTL } from './ttl.js'

export interface Env {
  DB: D1Database
  /** The signing key as a JWK (JSON). `npm run generate-key`. */
  JWT_PRIVATE_KEY: string
  BREVO_API_KEY?: string
  /** The address of this service, for the links in the mails and as `iss` of the tokens: https://id.schnackenburg.de */
  ISSUER: string
  /** The token cookie is shared with this domain and all below it (.schnackenburg.de). Without it only this address gets it. */
  COOKIE_DOMAIN?: string
  /** Where people may be sent back to, and who may call /session: patterns separated by commas, `*` for a host name or port. */
  ALLOWED_ORIGINS: string
  /** Who may sign in: addresses of these domains (comma separated) and these addresses. Both empty: everybody. */
  ALLOWED_EMAIL_DOMAINS?: string
  ALLOWED_EMAILS?: string
  /** The addresses of the helpers, who make accounts for people without a mail address (/helfen). */
  HELPER_EMAILS?: string
  /** Where somebody goes after signing in with the link of a helper, when no place was given (an address of an allowed origin). */
  INVITE_RETURN?: string
  MAIL_FROM: string
  MAIL_FROM_NAME?: string
  /** Only test has it (infra.yaml: secrets_in): the automated tests sign in with it as TEST_ACCOUNT, without a mail. Production must never get it. */
  TEST_LOGIN_PASSWORD?: string
  /** `development` shows the link on the page instead of sending a mail (when there is no BREVO_API_KEY). */
  ENVIRONMENT?: string
}

/** The account the automated tests sign in as (POST /test-login): it has no real address and is made with its name and handle on its first use. */
export const TEST_ACCOUNT = { email: 'testkonto@test.invalid', name: 'Testkonto', handle: 'testkonto' }

export interface Deps {
  mailer?: Mailer
  now?: () => number
}

/** Locally, pages of the same network may call the service: a phone that reaches the machine of the developer. */
const LOCAL_NETWORK_ORIGINS = ['http://192.168.*:*', 'http://10.*:*', 'http://172.*:*', 'http://*.local:*']

const EMAILS_PER_HOUR = 5
const REQUESTS_PER_HOUR_AND_ADDRESS = 30
const SESSION_COOKIE = 'id_session'
const TOKEN_COOKIE = 'id_token'

const json = (body: unknown, status = 200, headers: Record<string, string> = {}): Response =>
  new Response(JSON.stringify(body), { status, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers } })

function emailAllowed(email: string, env: Env): boolean {
  const domains = splitList(env.ALLOWED_EMAIL_DOMAINS).map((d) => d.toLowerCase())
  const emails = splitList(env.ALLOWED_EMAILS).map((e) => e.toLowerCase())
  if (!domains.length && !emails.length) return true
  return emails.includes(email) || domains.includes(email.slice(email.lastIndexOf('@') + 1))
}

export async function handle(request: Request, env: Env, deps: Deps = {}): Promise<Response> {
  const url = new URL(request.url)
  const now = (deps.now ?? Date.now)()
const development = env.ENVIRONMENT === 'development'
// `iss` of the tokens is the configured address. The address of the links is the one the request came to: locally that is the machine of the
// developer by its name or its address in the network, so a phone can sign in too. Never so in production.
const tokenIssuer = new URL(env.ISSUER).origin
const issuer = development ? url.origin : tokenIssuer
const secure = issuer.startsWith('https:')
const patterns = [...splitList(env.ALLOWED_ORIGINS), ...(development ? LOCAL_NETWORK_ORIGINS : [])]
const origin = request.headers.get('origin')
/** Locally the service has its name (`.localhost`) only on the machine itself; a phone in the network knows the address of the machine and the ports. */
const byName = !development || !env.COOKIE_DOMAIN || `.${url.hostname}`.endsWith(env.COOKIE_DOMAIN)
/** Where one lands after an invitation: for a phone the photo site at the address of the machine (port 4001). */
const inviteReturn = byName ? env.INVITE_RETURN : `http://${url.hostname}:4001/`

  const sessionCookie = (value: string, maxAge: number) => cookie(SESSION_COOKIE, value, { maxAge, secure })
  const tokenCookie = (value: string, maxAge: number) => cookie(TOKEN_COOKIE, value, { maxAge, secure, domain: byName ? env.COOKIE_DOMAIN : undefined })

  const issueToken = async (account: Account, keys: Keys): Promise<string> => {
    const iat = Math.floor(now / 1000)
    return sign({ iss: tokenIssuer, sub: account.id, iat, exp: iat + TOKEN_TTL, ...(account.handle ? { handle: account.handle } : {}), ...(account.name ? { name: account.name } : {}) }, keys)
  }

  /** The headers that let a page of an allowed origin read the answer (and send the cookies with the call). */
  const cors = (): Record<string, string> =>
    origin && (origin === issuer || originAllowed(origin, patterns))
      ? { 'access-control-allow-origin': origin, 'access-control-allow-credentials': 'true', vary: 'Origin' }
      : {}

  const sessionOf = async (): Promise<Account | null> => {
    const secret = readCookie(request, SESSION_COOKIE)
    return secret ? sessionAccount(env.DB, await sha256(secret), now) : null
  }

  const isHelper = (account: Account | null): boolean => !!account?.email && splitList(env.HELPER_EMAILS).map((e) => e.toLowerCase()).includes(account.email)

/** The handle of a person comes from the name: that name, or with a number when somebody else has it. False if no handle can be made of it. */
  const giveHandle = async (accountId: string, name: string): Promise<boolean> => {
    const base = handleFromName(name)
    if (!base) return false
    for (let n = 1; n <= 50; n++) {
      const suffix = n === 1 ? '' : `-${n}`
      const handle = base.slice(0, 30 - suffix.length).replace(/-+$/, '') + suffix
      if (!handleReserved(handle) && (await setHandle(env.DB, accountId, handle)) !== 'taken') return true
    }
    return false
  }

  /** Somebody is signed in only with a name and a handle; until then there is a session, but no token and no answer of /session. */
  const complete = (account: Account): boolean => !!account.name && !!account.handle
  const toName = (returnTo: string | null): string => `${issuer}/handle${returnTo ? `?return=${encodeURIComponent(returnTo)}` : ''}`

  /** What was typed as a name: single spaces, at most 80 characters; it must have letters in it. */
  const cleanName = (value: unknown): string => String(value ?? '').replace(/\s+/g, ' ').trim().slice(0, 80)
  const validName = (name: string): boolean => name.length >= 2 && /\p{L}/u.test(name)

  /** Starts a session for the account: both cookies, then on to the choice of a name, or back to where the person came from. */
  const startSession = async (account: Account, returnTo: string | null, ttl: number): Promise<Response> => {
    const secret = randomToken()
    await createSession(env.DB, await sha256(secret), account.id, now, ttl)
    await touchSeen(env.DB, account.id, now)
    // Somebody without a name gives one first, then goes on to where they came from.
    const named = complete(account)
    const headers = new Headers({ location: named ? (returnTo ?? `${issuer}/`) : toName(returnTo), 'cache-control': 'no-store' })
    headers.append('set-cookie', sessionCookie(secret, ttl / 1000))
    if (named) headers.append('set-cookie', tokenCookie(await issueToken(account, await loadKeys(env.JWT_PRIVATE_KEY)), TOKEN_TTL))
    return new Response(null, { status: 303, headers })
  }

  /** The account of an address (made on the first sign-in), signed in. */
  const signInEmail = async (email: string, returnTo: string | null): Promise<Response> => {
    let account = await accountByEmail(env.DB, email)
    if (!account) {
      try {
        await createAccount(env.DB, ulid(now), email, now)
      } catch {
        // Two links of a new address used at the same moment: the other one made the account.
      }
      account = await accountByEmail(env.DB, email)
    }
    if (!account) throw new Error('The account could not be made')
    return startSession(account, returnTo, SESSION_TTL)
  }

  // A form of this service is posted from this service. A browser always says where a POST comes from.
  const fromHere = !origin || origin === issuer
  // The calls of the other sites (session, logout) come from an allowed origin, or from here.
  const fromAllowed = !origin || origin === issuer || originAllowed(origin, patterns)

  try {
    if (request.method === 'OPTIONS' && (url.pathname === '/session' || url.pathname === '/logout')) {
      if (!origin || !cors()['access-control-allow-origin']) return new Response(null, { status: 403 })
      return new Response(null, { status: 204, headers: { ...cors(), 'access-control-allow-methods': 'GET, POST', 'access-control-allow-headers': 'content-type', 'access-control-max-age': '600' } })
    }

    if (request.method === 'GET' && url.pathname === '/.well-known/jwks.json') {
      return json(jwksOf(await loadKeys(env.JWT_PRIVATE_KEY)), 200, { 'cache-control': 'public, max-age=3600', 'access-control-allow-origin': '*' })
    }

    // A colour per environment, so that the tabs can be told apart (style/icons/generate.rb); what is not deployed is local.
    if (request.method === 'GET' && url.pathname === '/icon.svg') {
      return new Response(ID_ICONS[env.ENVIRONMENT as keyof typeof ID_ICONS] ?? ID_ICONS.local, { headers: { 'content-type': 'image/svg+xml', 'cache-control': 'public, max-age=86400' } })
    }
    if (request.method === 'GET' && url.pathname === '/robots.txt') {
      return new Response('User-agent: *\nDisallow: /\n', { headers: { 'content-type': 'text/plain' } })
    }

    if (request.method === 'GET' && url.pathname === '/') {
      const account = await sessionOf()
      if (account && !complete(account)) return Response.redirect(toName(safeReturn(url.searchParams.get('return'), patterns)), 303)
      if (account) return signedInPage(account.name ?? account.email ?? account.note ?? account.handle ?? '', isHelper(account))
      return loginPage(safeReturn(url.searchParams.get('return'), patterns))
    }

    if (request.method === 'POST' && url.pathname === '/login') {
      if (!fromHere) return new Response('Forbidden', { status: 403 })
      const form = await request.formData()
      const email = normalizeEmail(form.get('email'))
      const returnTo = safeReturn(form.get('return'), patterns)
      if (!email) return loginPage(returnTo, 'Ungültige Adresse', String(form.get('email') ?? ''))
      if (!emailAllowed(email, env)) return notAllowedPage(email)

      const emailHash = await sha256(`email:${email}`)
      const ipHash = await sha256(`ip:${request.headers.get('cf-connecting-ip') ?? 'unknown'}`)
      const counts = await requestCounts(env.DB, emailHash, ipHash, now)
      // Locally (ENVIRONMENT = development) there is no limit: testing the login takes more than five links an hour.
      if (!development && (counts.email >= EMAILS_PER_HOUR || counts.ip >= REQUESTS_PER_HOUR_AND_ADDRESS)) return tooManyPage()
      await recordRequest(env.DB, emailHash, ipHash, now)
      await cleanUp(env.DB, now)

      const mailer = deps.mailer ?? (env.BREVO_API_KEY ? brevoMailer(env.BREVO_API_KEY, { email: env.MAIL_FROM, name: env.MAIL_FROM_NAME ?? 'Schnackenburg' }) : development ? logMailer() : null)
      if (!mailer) {
        console.error('No mail is configured: set BREVO_API_KEY')
        return mailFailedPage()
      }
      const token = randomToken()
      const ticket = randomToken()
      const code = randomCode()
      await createLoginToken(env.DB, await sha256(token), await sha256(`ticket:${ticket}`), await sha256(`code:${ticket}:${code}`), email, now)
      const link = `${issuer}/verify?token=${token}${returnTo ? `&return=${encodeURIComponent(returnTo)}` : ''}`
      const mail = loginMail(link, code, LOGIN_TTL / 60000)
      try {
        await mailer.send({ to: email, ...mail })
      } catch (error) {
        console.error('Sending the mail failed:', error)
        return mailFailedPage()
      }
      return sentPage(email, ticket, returnTo, development && !env.BREVO_API_KEY && !deps.mailer ? { link, code } : undefined)
    }

    if (request.method === 'POST' && url.pathname === '/code') {
      if (!fromHere) return new Response('Forbidden', { status: 403 })
      const form = await request.formData()
      const ticket = String(form.get('ticket') ?? '')
      const returnTo = safeReturn(form.get('return'), patterns)
      // six boxes (`d`), or one field (`code`)
      const code = (form.getAll('d').length ? form.getAll('d').join('') : String(form.get('code') ?? '')).replace(/\s+/g, '')
      const email = ticket && /^[0-9]{6}$/.test(code) ? await consumeCode(env.DB, await sha256(`ticket:${ticket}`), await sha256(`code:${ticket}:${code}`), now) : null
      if (!email) return sentPage(null, ticket, returnTo, undefined, 'Falscher Code')
      return signInEmail(email, returnTo)
    }

    // The sign-in of the automated tests: only where the password is set (dev). Everywhere else this address does not exist.
    if (request.method === 'POST' && url.pathname === '/test-login' && env.TEST_LOGIN_PASSWORD) {
      if (!fromHere) return new Response('Forbidden', { status: 403 })
      const form = await request.formData()
      const given = await sha256(`test-login:${String(form.get('password') ?? '')}`)
      if (given !== (await sha256(`test-login:${env.TEST_LOGIN_PASSWORD}`))) return new Response('Forbidden', { status: 403 })
      let account = await accountByEmail(env.DB, TEST_ACCOUNT.email)
      if (!account) await createAccount(env.DB, ulid(now), TEST_ACCOUNT.email, now)
      account = await accountByEmail(env.DB, TEST_ACCOUNT.email)
      if (!account) throw new Error('The account of the tests could not be made')
      if (!account.name) await saveProfile(env.DB, account.id, { name: TEST_ACCOUNT.name }, now)
      if (!account.handle && (await setHandle(env.DB, account.id, TEST_ACCOUNT.handle)) !== 'ok') throw new Error(`The handle ${TEST_ACCOUNT.handle} is taken`)
      return startSession((await accountById(env.DB, account.id))!, safeReturn(form.get('return'), patterns), SESSION_TTL)
    }

    if (request.method === 'GET' && url.pathname === '/verify') {
      const token = url.searchParams.get('token')
      if (!token) return invalidLinkPage()
      return confirmPage(token, safeReturn(url.searchParams.get('return'), patterns))
    }

    if (request.method === 'POST' && url.pathname === '/verify') {
      if (!fromHere) return new Response('Forbidden', { status: 403 })
      const form = await request.formData()
      const token = form.get('token')
      const email = typeof token === 'string' && token ? await consumeLoginToken(env.DB, await sha256(token), now) : null
      if (!email) return invalidLinkPage()

      return signInEmail(email, safeReturn(form.get('return'), patterns))
    }

    // --- the link of a helper: signs in as an account that has no address ---
    if (request.method === 'GET' && url.pathname === '/einladung') {
      const token = url.searchParams.get('token')
      if (!token) return invalidLinkPage()
      const invited = await inviteAccount(env.DB, await sha256(token), now)
      return invited ? confirmPage(token, null, '/einladung', invited.note ?? invited.handle ?? '') : invalidLinkPage()
    }

    if (request.method === 'POST' && url.pathname === '/einladung') {
      if (!fromHere) return new Response('Forbidden', { status: 403 })
      const token = (await request.formData()).get('token')
      const accountId = typeof token === 'string' && token ? await consumeInvite(env.DB, await sha256(token), now) : null
      const account = accountId ? await accountById(env.DB, accountId) : null
      if (!account) return invalidLinkPage()
      return startSession(account, safeReturn(inviteReturn, patterns), HELPED_SESSION_TTL)
    }

    // --- the helpers: accounts for people without a mail address ---
    if (url.pathname === '/helfen' || url.pathname.startsWith('/helfen/')) {
      const account = await sessionOf()
      if (!account) return Response.redirect(`${issuer}/`, 303)
      if (!isHelper(account)) return notAllowedPage(account.email ?? '')
      const showLink = (token: string, note: string): Response => {
        const link = `${issuer}/einladung?token=${token}`
        return invitePage(note, link, qrSvg(link))
      }
      const newLink = async (target: Account, note: string): Promise<Response> => {
        if (!target.handle) await giveHandle(target.id, note)
        const token = randomToken()
        await createInvite(env.DB, await sha256(token), target.id, now)
        return showLink(token, note)
      }

      if (request.method === 'GET' && url.pathname === '/helfen') return helpPage()
      if (request.method !== 'POST' || !fromHere) return new Response('Forbidden', { status: 403 })
      const form = await request.formData()

      // One account per person: the same name gets another link for the account that is there.
      if (url.pathname === '/helfen/neu') {
        const note = String(form.get('name') ?? '').trim().slice(0, 80)
        if (!handleFromName(note)) return helpPage(note ? 'Ungültiger Name' : 'Name fehlt', note)
        const known = await helpedAccountByName(env.DB, note)
        if (known) return newLink(known, known.name ?? note)
        const id = ulid(now)
        await createAccount(env.DB, id, null, now, note, account.id)
        await saveProfile(env.DB, id, { name: note }, now)
        const made = await helpedAccount(env.DB, id)
        if (!made) throw new Error('The account could not be made')
        return newLink(made, note)
      }
    }

// --- the name: asked once of somebody who has none (and the handle for the address of their page is made of it) ---
    if (url.pathname === '/handle' && (request.method === 'GET' || request.method === 'POST')) {
      const account = await sessionOf()
      if (!account) return Response.redirect(`${issuer}/`, 303)
      if (request.method === 'GET') {
        const returnTo = safeReturn(url.searchParams.get('return'), patterns)
        return complete(account) ? Response.redirect(returnTo ?? `${issuer}/`, 303) : namePage(returnTo, undefined, account.name ?? '')
      }
      if (!fromHere) return new Response('Forbidden', { status: 403 })
      const form = await request.formData()
      const returnTo = safeReturn(form.get('return'), patterns)
      let named = account
      // Name and handle are made once; a name that is set is changed in the profile.
      if (!complete(account)) {
        const typed = String(form.get('name') ?? '')
        const name = cleanName(typed)
        // Another address of somebody who is there already: they sign out here and sign in with the address of their account.
        if (form.get('other')) {
          const secret = readCookie(request, SESSION_COOKIE)
          if (secret) await deleteSession(env.DB, await sha256(secret))
          const headers = new Headers({ location: returnTo ? `${issuer}/?return=${encodeURIComponent(returnTo)}` : `${issuer}/`, 'cache-control': 'no-store' })
          headers.append('set-cookie', sessionCookie('', 0))
          headers.append('set-cookie', tokenCookie('', 0))
          return new Response(null, { status: 303, headers })
        }
        if (!validName(name)) return namePage(returnTo, 'Ungültiger Name', typed)
        if (!form.get('confirmed')) {
          const other = (await otherNames(env.DB, account.id)).find((existing) => similarNames(existing, name))
          if (other) return sameNamePage(returnTo, name, other)
        }
        if (!(await giveHandle(account.id, name))) return namePage(returnTo, 'Ungültiger Name', typed)
        await saveProfile(env.DB, account.id, { name }, now)
        named = (await accountById(env.DB, account.id)) ?? account
      }
      const headers = new Headers({ location: returnTo ?? `${issuer}/`, 'cache-control': 'no-store' })
      headers.append('set-cookie', tokenCookie(await issueToken(named, await loadKeys(env.JWT_PRIVATE_KEY)), TOKEN_TTL))
      return new Response(null, { status: 303, headers })
    }

    // --- the profile: the name, and a phone number if the person gives one (private) ---
    if (url.pathname === '/profile' && (request.method === 'GET' || request.method === 'POST')) {
      const account = await sessionOf()
      if (!account) return Response.redirect(`${issuer}/`, 303)
      if (!complete(account)) return Response.redirect(`${issuer}/handle`, 303)
      if (request.method === 'GET') {
        const profile = await profileOf(env.DB, account.id)
        return profilePage(profile.name ?? '', profile.phone ?? '')
      }
      if (!fromHere) return new Response('Forbidden', { status: 403 })
      const form = await request.formData()
      const typedName = String(form.get('name') ?? '')
      const typedPhone = String(form.get('phone') ?? '')
      const name = cleanName(typedName)
      const phone = typedPhone.replace(/[^\d+()/\s.-]/g, '').replace(/\s+/g, ' ').trim().slice(0, 30)
      if (!validName(name)) return profilePage(typedName, typedPhone, 'Ungültiger Name')
      if (phone && phone.replace(/\D/g, '').length < 5) return profilePage(typedName, typedPhone, 'Ungültige Nummer')
      await saveProfile(env.DB, account.id, { name, phone: phone || null }, now)
      const headers = new Headers({ location: `${issuer}/`, 'cache-control': 'no-store' })
      const saved = (await accountById(env.DB, account.id)) ?? account
      headers.append('set-cookie', tokenCookie(await issueToken(saved, await loadKeys(env.JWT_PRIVATE_KEY)), TOKEN_TTL))
      return new Response(null, { status: 303, headers })
    }

    if (request.method === 'GET' && url.pathname === '/session') {

      if (!fromAllowed) return new Response('Forbidden', { status: 403 })
      const account = await sessionOf()
      if (!account || !complete(account)) {
        const headers = new Headers({ ...cors(), 'content-type': 'application/json', 'cache-control': 'no-store' })
        headers.append('set-cookie', tokenCookie('', 0))
        return new Response('{}', { status: 401, headers })
      }
      await touchSeen(env.DB, account.id, now)
      const keys = await loadKeys(env.JWT_PRIVATE_KEY)
      const headers = new Headers({ ...cors(), 'content-type': 'application/json', 'cache-control': 'no-store' })
      // Every use lets the session live on, and the cookie with it.
      const secret = readCookie(request, SESSION_COOKIE)
      const ttl = secret ? await extendSession(env.DB, await sha256(secret), now) : null
      if (secret && ttl) headers.append('set-cookie', sessionCookie(secret, ttl / 1000))
      headers.append('set-cookie', tokenCookie(await issueToken(account, keys), TOKEN_TTL))
      return new Response(JSON.stringify({ sub: account.id, handle: account.handle, name: account.name, exp: Math.floor(now / 1000) + TOKEN_TTL }), { status: 200, headers })
    }

    if (request.method === 'POST' && url.pathname === '/logout') {
      if (!fromAllowed) return new Response('Forbidden', { status: 403 })
      const secret = readCookie(request, SESSION_COOKIE)
      if (secret) await deleteSession(env.DB, await sha256(secret))
      const isForm = (request.headers.get('content-type') ?? '').includes('form')
      const headers = new Headers({ 'cache-control': 'no-store', ...cors() })
      headers.append('set-cookie', sessionCookie('', 0))
      headers.append('set-cookie', tokenCookie('', 0))
      if (!isForm) return new Response(null, { status: 204, headers })
      headers.set('location', safeReturn((await request.formData()).get('return'), patterns) ?? `${issuer}/`)
      return new Response(null, { status: 303, headers })
    }

    return new Response('Not found', { status: 404 })
  } catch (error) {
    console.error(error)
    return new Response('Fehler', { status: 500 })
  }
}

export default {
  fetch: (request: Request, env: Env): Promise<Response> => handle(request, env),
}
