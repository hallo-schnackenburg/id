import { DatabaseSync } from 'node:sqlite'
import { readdirSync, readFileSync } from 'node:fs'
import { handle, type Deps, type Env } from '../src/index.js'
import type { Mail, Mailer } from '../src/mail.js'
import type { D1Database, D1Statement } from '../src/store.js'
import { generateKey } from '../src/tokens.js'

/** A D1 on top of node:sqlite, so the tests run the real SQL of the migrations. */
export function memoryDb(): D1Database {
  const sqlite = new DatabaseSync(':memory:')
  for (const name of readdirSync(new URL('../migrations/', import.meta.url)).sort()) sqlite.exec(readFileSync(new URL(`../migrations/${name}`, import.meta.url), 'utf8'))
  const statement = (sql: string, values: unknown[] = []): D1Statement => ({
    bind: (...next) => statement(sql, next),
    first: async <T>() => ((sqlite.prepare(sql).get(...(values as never[])) as T | undefined) ?? null),
    all: async <T>() => ({ results: sqlite.prepare(sql).all(...(values as never[])) as T[] }),
    run: async () => ({ meta: { changes: Number(sqlite.prepare(sql).run(...(values as never[])).changes) } }),
  })
  return { prepare: (sql) => statement(sql) }
}

export const key = await generateKey()

export function makeEnv(over: Partial<Env> = {}): Env {
  return {
    DB: memoryDb(),
    JWT_PRIVATE_KEY: key,
    ISSUER: 'https://id.schnackenburg.de',
    COOKIE_DOMAIN: '.schnackenburg.de',
    ALLOWED_ORIGINS: 'https://*.schnackenburg.de',
    MAIL_FROM: 'anmeldung@mail.schnackenburg.de',
    ...over,
  }
}

export function fakeMailer(): Mailer & { sent: Mail[]; fail: boolean } {
  const mailer = {
    sent: [] as Mail[],
    fail: false,
    async send(mail: Mail) {
      if (mailer.fail) throw new Error('down')
      mailer.sent.push(mail)
    },
  }
  return mailer
}

const ISSUER = 'https://id.schnackenburg.de'

export function post(path: string, fields: Record<string, string>, headers: Record<string, string> = {}): Request {
  return new Request(`${ISSUER}${path}`, { method: 'POST', headers: { origin: ISSUER, ...headers }, body: new URLSearchParams(fields) })
}

export const get = (path: string, headers: Record<string, string> = {}): Request => new Request(`${ISSUER}${path}`, { headers })

/** The cookies a response sets, as a header for the next request (deleted ones are left out). */
export function cookiesOf(response: Response): Record<string, string> {
  const jar: Record<string, string> = {}
  for (const line of response.headers.getSetCookie()) {
    const [pair, ...attributes] = line.split(';').map((part) => part.trim())
    const [name, ...value] = pair.split('=')
    if (!attributes.includes('Max-Age=0')) jar[name] = value.join('=')
  }
  return jar
}

export const cookieHeader = (jar: Record<string, string>): string => Object.entries(jar).map(([k, v]) => `${k}=${v}`).join('; ')

/** The token in a mail. */
export function tokenOf(mail: Mail): string {
  const link = mail.text.match(/https?:\/\/\S+/)![0]
  return new URL(link).searchParams.get('token')!
}

/** The code in a mail. */
export const codeOf = (mail: Mail): string => mail.text.match(/Anmeldung: (\d{6})/)![1]

/**
 * Asks for a link and uses it: the response of the sign-in, with the cookies. A new account is asked for a name; unless `unnamed` is set, the name is
 * given at once (the local part of the address, with "Test"), and the response then has both cookies and the place to go on to after the name.
 */
export async function signIn(env: Env, deps: Deps, email = 'anna@example.de', fields: Record<string, string> = {}, options: { unnamed?: boolean } = {}): Promise<Response> {
  const mailer = fakeMailer()
  await handle(post('/login', { email, ...fields }), env, { ...deps, mailer })
  const verified = await handle(post('/verify', { token: tokenOf(mailer.sent[0]), ...fields }), env, deps)
  if (options.unnamed || !new URL(verified.headers.get('location') ?? ISSUER).pathname.startsWith('/handle')) return verified
  const session = cookiesOf(verified).id_session
  const local = email.split('@')[0].replace(/[^a-z]/gi, '') || 'Anna'
  const named = await handle(post('/handle', { name: `${local[0].toUpperCase()}${local.slice(1)} Test`, ...(fields.return ? { return: fields.return } : {}) }, { cookie: `id_session=${session}` }), env, deps)
  const headers = new Headers({ location: named.headers.get('location') ?? `${ISSUER}/` })
  for (const line of verified.headers.getSetCookie()) headers.append('set-cookie', line)
  for (const line of named.headers.getSetCookie()) headers.append('set-cookie', line)
  return new Response(null, { status: 303, headers })
}
