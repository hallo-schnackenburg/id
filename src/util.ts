// Small helpers: encoding, hashes, ids, cookies, and the checks for addresses a person may come from or be sent back to.

const encoder = new TextEncoder()

export const toBase64Url = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
export const fromBase64Url = (text: string): Uint8Array<ArrayBuffer> => Uint8Array.from(atob(text.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0))

/** A secret for a link or a cookie: 32 random bytes. Only its hash is stored. */
export function randomToken(bytes = 32): string {
  return toBase64Url(crypto.getRandomValues(new Uint8Array(bytes)))
}

export async function sha256(text: string): Promise<string> {
  return toBase64Url(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(text))))
}

const CROCKFORD = '0123456789abcdefghjkmnpqrstvwxyz'

/** A ULID in lower case (the ids of the contents database): 10 characters of time, 16 of randomness. */
export function ulid(now = Date.now()): string {
  let time = ''
  for (let t = now, i = 0; i < 10; i++, t = Math.floor(t / 32)) time = CROCKFORD[t % 32] + time
  const random = crypto.getRandomValues(new Uint8Array(16))
  return time + Array.from(random, (b) => CROCKFORD[b % 32]).join('')
}

/** The address as it is kept (lower case, no spaces), or null when it cannot be an address. */
export function normalizeEmail(value: unknown): string | null {
  if (typeof value !== 'string') return null
  const email = value.trim().toLowerCase()
  return email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ? email : null
}

/** `*` in a pattern stands for one or more letters, digits, dots or hyphens: `https://*.schnackenburg.de`, `http://localhost:*`. */
function patternToRegExp(pattern: string): RegExp {
  const parts = pattern.trim().split('*').map((part) => part.replace(/[.+?^${}()|[\]\\]/g, '\\$&'))
  return new RegExp(`^${parts.join('[a-z0-9.-]+')}$`, 'i')
}

export function splitList(value: string | undefined): string[] {
  return (value ?? '').split(',').map((part) => part.trim()).filter(Boolean)
}

export function originAllowed(origin: string | null | undefined, patterns: string[]): boolean {
  return !!origin && patterns.some((pattern) => patternToRegExp(pattern).test(origin))
}

/** Where a person may be sent back to after signing in: an address of one of the allowed origins, else nothing. */
export function safeReturn(value: unknown, patterns: string[]): string | null {
  if (typeof value !== 'string' || !value) return null
  try {
    const url = new URL(value)
    return (url.protocol === 'https:' || url.protocol === 'http:') && originAllowed(url.origin, patterns) ? url.toString() : null
  } catch {
    return null
  }
}

export interface CookieOptions {
  maxAge: number
  secure: boolean
  /** Without it the cookie belongs to the address that set it only. */
  domain?: string
}

/** HttpOnly, SameSite=Lax. `maxAge` 0 deletes the cookie (with the same domain it was set with). */
export function cookie(name: string, value: string, options: CookieOptions): string {
  return [`${name}=${value}`, 'Path=/', `Max-Age=${options.maxAge}`, 'HttpOnly', 'SameSite=Lax', options.secure ? 'Secure' : '', options.domain ? `Domain=${options.domain}` : '']
    .filter(Boolean)
    .join('; ')
}

export function readCookie(request: Request, name: string): string | undefined {
  for (const part of (request.headers.get('cookie') ?? '').split(';')) {
    const [key, ...value] = part.trim().split('=')
    if (key === name) return value.join('=')
  }
  return undefined
}

export const escapeHtml = (text: string): string =>
  text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')

const UMLAUTS: Record<string, string> = { ä: 'ae', ö: 'oe', ü: 'ue', ß: 'ss' }
export const HANDLE = /^[a-z0-9]+(-[a-z0-9]+)*$/
const RESERVED = new Set(['id', 'me', 'ich', 'api', 'admin', 'www', 'photos', 'fotos', 'news', 'calendar', 'website', 'editor', 'login', 'logout', 'verify', 'handle', 'session', 'schnackenburg', 'root', 'support', 'mail'])

const slug = (value: string): string =>
  value
    .toLowerCase()
    .replace(/[äöüß]/g, (c) => UMLAUTS[c])
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')

/** What a person types as a name, as a handle: lower case, umlauts written out, everything else a single hyphen. Null if nothing usable is left. */
export function normalizeHandle(value: unknown): string | null {
  if (typeof value !== 'string') return null
  const handle = slug(value)
  return handle.length >= 3 && handle.length <= 30 && HANDLE.test(handle) ? handle : null
}

/** The handle for the full name of a person, shortened to fit. Null if too little is left. */
export function handleFromName(name: string): string | null {
  const handle = slug(name).slice(0, 30).replace(/-+$/, '')
  return handle.length >= 3 && HANDLE.test(handle) ? handle : null
}

export const handleReserved = (handle: string): boolean => RESERVED.has(handle)

/** The parts of a name that are left out when names are compared ("Ernst von Winterfeld" is "Ernst Winterfeld"). */
const PARTICLES = new Set(['von', 'vom', 'v', 'zu', 'zur', 'zum', 'van', 'de', 'der', 'den', 'di', 'da'])

const words = (name: string): string[] => slug(name).split('-').filter((w) => w && !PARTICLES.has(w))

/** At most one letter added, left out or changed (a typo), counted only in words of four letters or more. */
function nearly(a: string, b: string): boolean {
  if (a === b) return true
  if (Math.min(a.length, b.length) < 4 || Math.abs(a.length - b.length) > 1) return false
  let i = 0
  while (i < a.length && a[i] === b[i]) i++
  return a.slice(i + 1) === b.slice(i + 1) || a.slice(i + 1) === b.slice(i) || a.slice(i) === b.slice(i + 1)
}

/**
 * Whether two names may be the same person, so that somebody new is asked first: written alike after umlauts, accents, case, hyphens and particles like
 * "von", the first given name and the surname alike (other given names may be missing), in either order, with at most one typo.
 */
export function similarNames(a: string, b: string): boolean {
  const x = words(a)
  const y = words(b)
  if (x.length === 0 || y.length === 0) return false
  if (x.length === 1 || y.length === 1) return x.length === y.length && nearly(x[0], y[0])
  const pair = (first: string, last: string, other: string[]): boolean => {
    const exact = first === other[0] && last === other[other.length - 1]
    const typo = (first === other[0] && nearly(last, other[other.length - 1])) || (nearly(first, other[0]) && last === other[other.length - 1])
    return exact || typo
  }
  return pair(x[0], x[x.length - 1], y) || pair(x[x.length - 1], x[0], y)
}

/** Six digits, for typing. */
export function randomCode(): string {
  return String(crypto.getRandomValues(new Uint32Array(1))[0] % 1_000_000).padStart(6, '0')
}
