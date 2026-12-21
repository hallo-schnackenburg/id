import { describe, expect, it } from 'vitest'
import { cookie, handleReserved, normalizeEmail, normalizeHandle, originAllowed, safeReturn, similarNames, ulid } from '../src/util.js'

const patterns = ['https://*.schnackenburg.de', 'http://localhost:*']

describe('ulid', () => {
  it('has the form of the ids of the contents database', () => {
    expect(ulid()).toMatch(/^[0-7][0-9a-hjkmnp-tv-z]{25}$/)
  })
  it('sorts by time', () => {
    expect(ulid(1_000_000_000_000) < ulid(1_900_000_000_000)).toBe(true)
  })
})

describe('normalizeEmail', () => {
  it('trims and lowers the case', () => expect(normalizeEmail('  Anna@Example.DE ')).toBe('anna@example.de'))
  it('refuses what is no address', () => {
    for (const value of ['', 'anna', 'anna@', '@example.de', 'a b@example.de', 'anna@example', null, 42]) expect(normalizeEmail(value)).toBeNull()
  })
})

describe('originAllowed', () => {
  it('matches the patterns', () => {
    expect(originAllowed('https://fotos.schnackenburg.de', patterns)).toBe(true)
    expect(originAllowed('https://a.dev.schnackenburg.de', patterns)).toBe(true)
    expect(originAllowed('http://localhost:5174', patterns)).toBe(true)
  })
  it('refuses the rest', () => {
    for (const origin of ['https://schnackenburg.de', 'https://evil.example', 'https://schnackenburg.de.evil.example', 'http://fotos.schnackenburg.de', 'https://evilschnackenburg.de', null]) {
      expect(originAllowed(origin, patterns)).toBe(false)
    }
  })
})

describe('safeReturn', () => {
  it('keeps an address of an allowed origin', () => {
    expect(safeReturn('https://fotos.schnackenburg.de/album/?a=1', patterns)).toBe('https://fotos.schnackenburg.de/album/?a=1')
  })
  it('refuses other sites, other schemes and things that are no address', () => {
    for (const value of ['https://evil.example/', 'https://fotos.schnackenburg.de.evil.example/', 'javascript:alert(1)', '//evil.example', '/relative', '', null, 3]) {
      expect(safeReturn(value, patterns)).toBeNull()
    }
  })
  it('refuses an address that hides another host in its user part', () => {
    expect(safeReturn('https://fotos.schnackenburg.de@evil.example/', patterns)).toBeNull()
  })
})

describe('cookie', () => {
  it('is HttpOnly and SameSite=Lax, Secure when asked, with the domain when given', () => {
    expect(cookie('a', 'b', { maxAge: 60, secure: true, domain: '.schnackenburg.de' })).toBe('a=b; Path=/; Max-Age=60; HttpOnly; SameSite=Lax; Secure; Domain=.schnackenburg.de')
    expect(cookie('a', 'b', { maxAge: 0, secure: false })).toBe('a=b; Path=/; Max-Age=0; HttpOnly; SameSite=Lax')
  })
})

describe('normalizeHandle', () => {
  it('makes a handle of what is typed', () => {
    expect(normalizeHandle('Anna Müller')).toBe('anna-mueller')
    expect(normalizeHandle('  --Straße 7--  ')).toBe('strasse-7')
    expect(normalizeHandle('bert_99')).toBe('bert-99')
  })
  it('refuses what is too short, too long or empty', () => {
    for (const value of ['ab', '!!!', '', 'x'.repeat(31), null, 5]) expect(normalizeHandle(value)).toBeNull()
  })
  it('knows the reserved names', () => {
    expect(handleReserved('admin')).toBe(true)
    expect(handleReserved('anna')).toBe(false)
  })
})

describe('similarNames', () => {
  // Names that may be the same person: the newcomer is asked first.
  const alike: [string, string][] = [
    ['Sven Fuchs', 'Sven Fuchs'],
    ['Sven Fuchs', '  sven   FUCHS '],
    ['Jürgen Müller', 'Juergen Mueller'],
    ['Renée Weiß', 'Renee Weiss'],
    ['Sven Fuchs', 'Fuchs Sven'],
    ['Sven Fuchs', 'Swen Fuchs'],
    ['Sven Fuchs', 'Sven Fuch'],
    ['Sven Fuchs', 'Sven Fuchss'],
    ['Ernst von Winterfeld', 'Ernst Winterfeld'],
    ['Ernst v. Winterfeld', 'Ernst Winterfeld'],
    ['Ernst August von Winterfeld', 'Ernst Winterfeld'],
    ['Anna-Lena Schulz', 'Anna Lena Schulz'],
    ['Anna Maria Schulz', 'Anna Schulz'],
    ['Willem van der Berg', 'Willem Berg'],
    ['Madonna', 'madonna'],
  ]
  // Different people.
  const different: [string, string][] = [
    ['Ernst Winter', 'Ernst Winterfeld'],
    ['Sven Fuchs', 'Anna Fuchs'],
    ['Sven Fuchs', 'Sven Wolf'],
    ['Swen Fuchs', 'Sven Fucks'],
    ['Ina Meier', 'Ida Meier'],
    ['Jan Bode', 'Jon Bode'],
    ['Anna Schulz', 'Schulz'],
    ['Sven Fuchs', 'Sven Fuchs-Müller'],
    ['Sven Fuchs', 'Sven Fuchsberger'],
    ['Sven Fuchs', ''],
    ['von der', 'von der'],
  ]
  for (const [a, b] of alike) it(`"${a}" and "${b}" may be the same person`, () => {
    expect(similarNames(a, b)).toBe(true)
    expect(similarNames(b, a)).toBe(true)
  })
  for (const [a, b] of different) it(`"${a}" and "${b}" are different people`, () => {
    expect(similarNames(a, b)).toBe(false)
    expect(similarNames(b, a)).toBe(false)
  })
})
