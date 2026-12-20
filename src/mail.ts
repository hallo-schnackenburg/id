// Sending the mail with the link. `Mailer` is all the rest of the code knows: Brevo is one way to do it, and replacing it is one function.

export interface Mail {
  to: string
  subject: string
  text: string
}

export interface Mailer {
  send(mail: Mail): Promise<void>
}

export interface Sender {
  email: string
  name: string
}

/** Brevo's transactional API (https://developers.brevo.com/reference/sendtransacemail). The sender's domain has to be authenticated there. */
export function brevoMailer(apiKey: string, from: Sender, fetchFn: typeof fetch = fetch): Mailer {
  return {
    async send(mail) {
      const response = await fetchFn('https://api.brevo.com/v3/smtp/email', {
        method: 'POST',
        headers: { 'api-key': apiKey, 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ sender: from, to: [{ email: mail.to }], subject: mail.subject, textContent: mail.text }),
      })
      if (!response.ok) throw new Error(`Brevo answered ${response.status}: ${(await response.text()).slice(0, 200)}`)
    },
  }
}

/** For local development: writes the mail to the log instead of sending it. */
export function logMailer(log: (line: string) => void = console.log): Mailer {
  return {
    async send(mail) {
      log(`[mail] to ${mail.to}: ${mail.subject}\n${mail.text}`)
    },
  }
}

export function loginMail(link: string, code: string, minutes: number): { subject: string; text: string } {
  return {
    subject: 'Anmeldung bei Schnackenburg',
    text: `Dein Code für die Anmeldung: ${code}\n\nOder mit diesem Link anmelden:\n${link}\n\nCode und Link sind ${minutes} Minuten gültig und können einmal verwendet werden.\n\nWenn du die Anmeldung nicht angefordert hast, kannst du diese Mail ignorieren.\n`,
  }
}
