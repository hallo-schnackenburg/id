// The pages of the service: small, German, no explanations. Plain HTML in the shared style (style/, written into shared-style.ts by style/bin/inline);
// nothing here runs a script except where said.

import { STYLE } from './shared-style.js'
import type { HelpedAccount } from './store.js'
import { escapeHtml as h } from './util.js'

/** Set while building (scripts/build-info.mjs, wrangler --define); absent in tests. */
declare const BUILD_INFO: string | undefined

const LOCAL = `
.build { display: flex; align-items: center; gap: var(--space-2); max-width: 26rem; margin: 0 auto; padding: 0 var(--space-5) var(--space-5); color: var(--muted); font-size: 12px; }
.build input { position: absolute; opacity: 0; pointer-events: none; }
.build label { display: inline-flex; cursor: pointer; opacity: 0.6; }
.build label:hover, .build input:checked + label, .build input:focus-visible + label { opacity: 1; }
.build span { display: none; }
.build input:checked ~ span { display: inline; }
main.card { max-width: 26rem; margin: var(--edge) auto 4rem; padding: var(--space-5); border-radius: var(--radius-3xl); background: var(--surface); }
main.card form { display: grid; grid-template-columns: minmax(0, 1fr); gap: var(--space-4); margin: 0; }
main.card p { margin: 0 0 var(--space-4); overflow-wrap: anywhere; }
#way-qr:checked ~ #panel-qr, #way-wa:checked ~ #panel-wa, #way-link:checked ~ #panel-link { visibility: visible; }
.way > .meta { margin: var(--space-4) 0 0; text-align: center; }
.qr { margin: 0; padding: var(--space-4); border-radius: var(--radius-3xl); background: var(--background); }
.qr svg { display: block; width: 100%; height: auto; padding: var(--space-4); border-radius: var(--radius-picture); background: #fff; }
form.profile .meta { margin: 0; }
.dev { overflow-wrap: anywhere; }
`

/**
 * `script` is the one script a page may carry. It is allowed by a nonce made for this response, so no other script can run on any page
 * of the service, whatever gets into the markup.
 */
/**
 * A form that is sent waits for the server (a mail goes out, a code is checked): its button shows that it works and takes no second click
 * (style/STYLE.md, "Warten"; the spinner shows after 300 ms). Coming back to the page (the back button) makes it plain again. Only pages that carry a
 * script anyway get it: a page without one stays without (the login page waits with the browser's own sign).
 */
const BUSY_SCRIPT = `
document.addEventListener('submit', (event) => {
  if (!event.defaultPrevented) event.target.querySelector('button[type=submit]')?.setAttribute('aria-busy', 'true')
})
addEventListener('pageshow', () => document.querySelectorAll('[aria-busy]').forEach((button) => button.removeAttribute('aria-busy')))
`

export function page(title: string, body: string, status = 200, own?: string): Response {
  const script = own === undefined ? undefined : body.includes('<form') ? BUSY_SCRIPT + own : own
  const nonce = script ? btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16)))) : null
  const html = `<!doctype html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<link rel="icon" type="image/svg+xml" href="/icon.svg">
<title>${h(title)}</title>
<style>${STYLE}${LOCAL}</style>
</head>
<body>
<main class="card">
${body}
</main>${typeof BUILD_INFO === 'string' ? `\n<footer class="build"><input type="checkbox" id="build" aria-label="Bauinformationen"><label for="build" title="Bauinformationen"><svg viewBox="0 0 16 16" width="16" height="16" aria-hidden="true"><circle cx="8" cy="8" r="6.5" fill="none" stroke="currentColor" stroke-width="1.3"/><path d="M8 7.2v4M8 4.8v.1" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg></label><span>${h(BUILD_INFO)}</span></footer>` : ''}${script ? `\n<script nonce="${nonce}">${script}</script>` : ''}
</body>
</html>
`
  return new Response(html, {
    status,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'content-security-policy': `default-src 'none'; img-src 'self'; style-src 'unsafe-inline';${nonce ? ` script-src 'nonce-${nonce}';` : ''} base-uri 'none'; frame-ancestors 'none'`,
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'same-origin',
    },
  })
}

/** The structure of every page (DESIGN.md, page header): the top group (site name, the back link below it), the title with its meta line, then the content. */
const view = (o: { back?: [href: string, text: string]; title: string; meta?: string; body: string }): string =>
  `<header class="page-head"><span class="site-name">Schnackenburg Login</span>${o.back ? `<a class="back" href="${o.back[0]}">${o.back[1]}</a>` : ''}</header>
<div class="page-title"><h1>${h(o.title)}</h1>${o.meta ? `<p class="meta">${h(o.meta)}</p>` : ''}</div>
<div class="page-body">${o.body}</div>`

/** A day as the helpers read it: 17.12. */
const day = (ms: number): string => new Intl.DateTimeFormat('de-DE', { day: 'numeric', month: 'numeric', timeZone: 'Europe/Berlin' }).format(ms)

const hidden = (name: string, value: string | null | undefined): string => (value ? `<input type="hidden" name="${name}" value="${h(value)}">` : '')
const error = (text?: string): string => (text ? `<p class="status error">${h(text)}</p>` : '')

export const loginPage = (returnTo: string | null, message?: string, email = ''): Response =>
  page(
    'Anmelden',
    view({ title: 'Anmelden', body: `${error(message)}<form method="post" action="/login">
<input class="field" type="email" name="email" value="${h(email)}" placeholder="E-Mail-Adresse" autocomplete="email" autofocus required>
${hidden('return', returnTo)}<button class="button button--xl button--block" type="submit">Anmelden</button>
</form>` }),
    message ? 400 : 200,
  )

/**
 * After the request for a link: the code of the mail is typed here, in the browser that asked (the ticket belongs to it). In development the link and the code
 * are shown as well, because no mail is sent.
 */
export const sentPage = (email: string | null, ticket: string, returnTo: string | null, dev?: { link: string; code: string }, message?: string): Response =>
  page(
    'Link gesendet',
    view({ title: 'Link gesendet', body: `${email ? `<p>${h(email)}</p>` : ''}${dev ? `<p class="dev"><a href="${h(dev.link)}">${h(dev.link)}</a></p><p>${h(dev.code)}</p>` : ''}
${error(message)}<form method="post" action="/code">
<div class="digits">${Array.from({ length: 6 }, (_, i) => `<input type="text" name="d" inputmode="numeric" pattern="[0-9]" maxlength="6" autocomplete="${i === 0 ? 'one-time-code' : 'off'}" aria-label="Ziffer ${i + 1}"${i === 0 ? ' autofocus' : ''} required>`).join('')}</div>
${hidden('ticket', ticket)}${hidden('return', returnTo)}<button class="button button--xl button--block" type="submit">Anmelden</button>
</form>` }),
    message ? 400 : 200,
    DIGITS_SCRIPT,
  )

/**
 * Six boxes, one digit each, that behave as one field: typing moves on, backspace moves back, a pasted or auto-filled code is spread over the boxes,
 * and the form is sent when the sixth is filled, once: a second send would cancel the first, which has used the code up, and show "wrong". Without the script the boxes are tabbed through and the button sends them.
 */
const DIGITS_SCRIPT = `
const form = document.forms[0]
const boxes = [...form.querySelectorAll('.digits input')]
let sent = false
form.addEventListener('submit', (event) => {
  if (sent) event.preventDefault()
  sent = true
})
const spread = (from, text) => {
  const digits = text.replace(/\\D/g, '')
  if (!digits) return
  for (let k = 0; k < digits.length && from + k < boxes.length; k++) boxes[from + k].value = digits[k]
  boxes[Math.min(from + digits.length, boxes.length - 1)].focus()
  if (boxes.every((box) => box.value)) form.requestSubmit()
}
boxes.forEach((box, i) => {
  box.addEventListener('focus', () => box.select())
  box.addEventListener('input', () => {
    const text = box.value
    box.value = ''
    spread(i, text)
  })
  box.addEventListener('keydown', (event) => {
    if (event.key === 'Backspace' && !box.value && i > 0) {
      event.preventDefault()
      boxes[i - 1].value = ''
      boxes[i - 1].focus()
    }
  })
})
`

export const notAllowedPage = (email: string): Response =>
  page('Nicht zugelassen', view({ back: ['/', '← Zurück'], title: 'Nicht zugelassen', body: `<p>${h(email)}</p>` }), 403)

export const tooManyPage = (): Response => page('Zu viele Anfragen', view({ back: ['/', '← Zurück'], title: 'Zu viele Anfragen', body: '' }), 429)

export const mailFailedPage = (): Response => page('Mail nicht gesendet', view({ back: ['/', '← Zurück'], title: 'Mail nicht gesendet', body: '' }), 502)

/**
 * The link of the mail only shows this page; the POST signs in. A mail program that looks at the link in advance must not use it up,
 * and one that does not run scripts does not. The page sends the form by itself; the button is for when no script runs. Its place in the
 * history is replaced by `/` first, so the back button does not return to a link that is used up. The same for the link of a helper
 * (`action` is then /einladung).
 */
export const confirmPage = (token: string, returnTo: string | null, action = '/verify', name?: string): Response => {
  const form = (title: string): string =>
    view({ title, body: `<form method="post" action="${action}">${hidden('token', token)}${hidden('return', returnTo)}<button class="button button--xl button--block" type="submit">Ok, anmelden</button></form>` })
  // The link of a helper shows the name and waits for the click; the link of a mail goes on by itself.
  return name === undefined
    ? page('Anmelden', form('Anmelden'), 200, "history.replaceState(null, '', '/'); document.forms[0].querySelector('button').setAttribute('aria-busy', 'true'); document.forms[0].submit()")
    : page('Anmelden', form(name))
}

export const invalidLinkPage = (): Response => page('Link ungültig', view({ back: ['/', '← Neuen Link anfordern'], title: 'Link ungültig', body: '' }), 400)

export const signedInPage = (who: string, helper = false): Response =>
  page(
    'Angemeldet',
    view({
      title: 'Angemeldet',
      body: `<p>${h(who)}</p><form method="post" action="/logout"><a class="button button--outline button--block" href="/profile">Profil</a>${helper ? '<a class="button button--outline button--block" href="/helfen">Anmelden helfen</a>' : ''}<button class="button button--outline button--block" type="submit">Abmelden</button></form>`,
    }),
  )

/** The name of the person, asked once after the first sign-in (and of an older account that has a handle but no name). */
export const namePage = (returnTo: string | null, message?: string, value = ''): Response =>
  page(
    'Registrieren',
    view({ title: 'Registrieren', body: `${error(message)}<form method="post" action="/handle">
<input class="field" type="text" name="name" value="${h(value)}" placeholder="Vor- und Nachname" aria-label="Name" maxlength="80" autocomplete="name" autofocus required>
${hidden('return', returnTo)}<button class="button button--xl button--block" type="submit">Weiter</button>
</form>` }),
    message ? 400 : 200,
  )

/**
 * Somebody new gave a name that somebody has already (or nearly): that may be the same person with another address. They sign in with the address of
 * that account, or go on as a person of their own. The address of the other account is never shown.
 */
export const sameNamePage = (returnTo: string | null, name: string, other: string): Response =>
  page(
    'Registrieren',
    view({ title: 'Registrieren', body: `<p>Es gibt schon „${h(other)}“. Wenn du das bist, melde dich mit der Adresse dieses Kontos an.</p>
<form method="post" action="/handle">
<input type="hidden" name="name" value="${h(name)}"><input type="hidden" name="confirmed" value="1">
${hidden('return', returnTo)}<button class="button button--xl button--block" type="submit" name="other" value="1">Andere Adresse</button>
<button class="button button--outline button--block" type="submit">Weiter</button>
</form>` }),
  )

/** What the person can change: the name and a phone number (private). */
export const profilePage = (name: string, phone: string, message?: string): Response =>
  page(
    'Profil',
    view({ back: ['/', '← Zurück'], title: 'Profil', body: `${error(message)}<form class="profile" method="post" action="/profile">
<input class="field" type="text" name="name" value="${h(name)}" placeholder="Name" aria-label="Name" maxlength="80" autocomplete="name" required>
<input class="field" type="tel" name="phone" value="${h(phone)}" placeholder="Telefon" aria-label="Telefon" maxlength="30" autocomplete="tel">
<button class="button button--xl button--block" type="submit">Speichern</button>
</form>` }),
    message ? 400 : 200,
  )

/** The helpers' page: the name of a person without a mail address, and a link for signing in. */
export const helpPage = (message?: string, name = ''): Response =>
  page(
    'Anmelden helfen',
    view({
      back: ['/', '← Zurück'],
      title: 'Anmelden helfen',
      body: `${error(message)}<form method="post" action="/helfen/neu">
<label><span class="label">Name</span><input class="field" type="text" name="name" value="${h(name)}" placeholder="Wem möchtest du helfen?" maxlength="80" autofocus required></label>
<button class="button button--xl button--block" type="submit">Weiter</button>
</form>`,
    }),
    message ? 400 : 200,
  )

const COPY_SCRIPT = `
const copy = document.getElementById('copy')
document.getElementById('way-link').hidden = false
document.querySelector('label[for=way-link]').hidden = false
copy.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(copy.dataset.link)
    copy.textContent = 'Kopiert'
    setTimeout(() => { copy.textContent = 'Link kopieren' }, 1500)
  } catch {}
})
`

/** The link for one person: as a QR code to scan (first tab), and to send by WhatsApp or copy. The tabs are radio buttons; the script only shows the tab that copies the link. */
export const invitePage = (name: string, link: string, svg: string): Response =>
  page(
    'Anmeldelink',
    view({
      back: ['/helfen', '← Anmelden helfen'],
      title: name,
      body: `<div class="tabs">
<input type="radio" name="way" id="way-qr" checked><input type="radio" name="way" id="way-wa"><input type="radio" name="way" id="way-link" hidden>
<div class="tablist"><label for="way-qr">QR-Code</label><label for="way-wa">WhatsApp</label><label for="way-link" hidden>Link</label></div>
<div class="way" id="panel-qr"><div class="qr">${svg}</div><p class="meta">7 Tage gültig</p></div>
<div class="way" id="panel-wa"><a class="button button--xl button--block" href="https://wa.me/?text=${encodeURIComponent(link)}">Per WhatsApp senden</a><p class="meta">7 Tage gültig</p></div>
<div class="way" id="panel-link"><button class="button button--xl button--block" id="copy" type="button" data-link="${h(link)}">Link kopieren</button><p class="meta">7 Tage gültig</p></div>
</div>`,
    }),
    200,
    COPY_SCRIPT,
  )
