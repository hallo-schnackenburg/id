# id

Single sign-in for all sites of Schnackenburg (`id.schnackenburg.de`). A Cloudflare Worker with D1; sign-in by a link in a mail, no passwords.

## How it works

- `POST /login` sends a link by mail (Brevo); the mail also holds a six-digit code, which is typed on the page that follows (`POST /code`) — for when the mail is read on another device. The code belongs to the browser that asked (a ticket on the page), and five wrong codes use the link up. `GET /verify` shows a button, `POST /verify` uses the link up (15 minutes, once) and signs in.
- Two cookies: `id_session` (opaque secret, 180 days after the last use, host-only on the id address) and `id_token` (JWT ES256, 1 hour, on `COOKIE_DOMAIN`, so all sites of the domain see it).
- A site's Worker reads `id_token` and checks it against `/.well-known/jwks.json`. Claims: `iss`, `sub` (account id), `iat`, `exp`, optional `handle`, optional `name` (the real name). No address in the token.
- Expired token: the site's page calls `GET /session` with credentials; while the session lives, a new token cookie is set.
- Profile: D1 table `profiles` (`name`, `phone`) and `accounts.last_seen_at` (written at most once an hour). Nobody is signed in without a name and a handle: until both exist, a session has no token cookie, `/session` answers 401 and the start page leads to `/handle`. The real name is asked once after the first sign-in (`/handle`; the handle for the address `/~/<handle>/` is made of it); `/profile` changes name and phone. Phone, address and last visit stay in D1: they are not in the token, not in `/session`, not in the data repos. The helpers see name, phone and last visit of the people they helped.
- `POST /logout` deletes the session and both cookies.
- Accounts without a mail address: the addresses in `HELPER_EMAILS` may open `/helfen` ("Anmelden helfen"), make an account with the name of the person ("Frau Meier"; the handle is made from it, with a number if it is taken) and get a link as QR code (first tab) or WhatsApp button (`/einladung?token=`, 7 days, once). The link shows the name and waits for one click ("Ok, anmelden"); it signs in for a year after the last use and goes on to `INVITE_RETURN`. The same name gets another link for the same account (one account per person; earlier links stay valid). Such an account has no address, so it can never be a helper.
- Who may sign in: `ALLOWED_EMAIL_DOMAINS` / `ALLOWED_EMAILS`; both empty means everybody.
- Rate limits: 5 links per hour and address, 30 requests per hour and IP. Not in local development (`ENVIRONMENT = "development"`).

## Local

```
npm install
npm run generate-key        # prints a key; put it into .secrets/local as JWT_PRIVATE_KEY='<json>'
npm run migrate:local
npm run local                # port 8790; http://id.schnackenburg.localhost with `bin/infra local` (infra); the link is shown on the page, no mail
npm test
```

The pages use the shared style: after changing `style/` run `style/bin/inline id/src/shared-style.ts` (the font is left out, the pages use the system font).

## Deploy

Per environment (`dev`, `production`): see `editor/doc/einrichtung.md`, section *id*.

## Phone in the local network

`npm run local` listens on all addresses. With `ENVIRONMENT = "development"` the service names itself as the request came to it (`http://<ip of the machine>:8790` from a phone), allows pages of the local network (`192.168.*`, `10.*`, `172.*`, `*.local`) as origins sets its cookies for that machine alone (not for `COOKIE_DOMAIN`), and `INVITE_RETURN` is the photo site there (port 4001). The tokens keep the configured `ISSUER` as `iss`. In production only the configured address counts.
