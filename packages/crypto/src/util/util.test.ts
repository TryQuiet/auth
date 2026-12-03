import { describe, expect, it } from 'vitest'
// Through the package entry, which waits for libsodium to load
import { base58, base64, keyToBytes, type Base64 } from '../index.js'

describe('base58', () => {
  describe('detect', () => {
    it('recognizes a base58 string', () => {
      expect(base58.detect('5VbnBWz6kBnV2wfJZaPgv81Mj7QtAsPmq3QZgc3z1eKYnnG3KSHtCD67')).toBe(true)
    })

    it('doesnt recognize a non-base58 string', () => {
      expect(base58.detect('1 can be confused with I and l')).toBe(false)
    })
  })
})

describe('keyToBytes', () => {
  it('converts a base64url string to bytes', () => {
    const key =
      'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-Pw' as Base64
    const bytes = keyToBytes(key)

    expect(bytes instanceof Uint8Array).toBe(true)
    expect([...bytes]).toEqual([...Array.from({ length: 64 }).keys()])
  })

  it('converts a utf8 string to bytes', () => {
    const key = 'abcdef'
    const bytes = keyToBytes(key, 'utf8')

    expect(bytes instanceof Uint8Array).toBe(true)
    expect(bytes).toHaveLength(6)
  })
})

describe('base64', () => {
  it('round-trips bytes of every length as URL-safe base64 without padding', () => {
    for (let length = 0; length < 70; length++) {
      const bytes = Uint8Array.from({ length }, (_, i) => (i * 37 + length) % 256)
      const encoded = base64.encode(bytes)
      expect(encoded).toMatch(/^[\w-]*$/)
      expect(base64.decode(encoded)).toEqual(bytes)
    }
  })

  it('uses - and _ where standard base64 uses + and /', () => {
    expect(base64.encode(Uint8Array.from([0xfb, 0xff]))).toBe('-_8')
  })

  // Each byte string has exactly one encoding, so a key can't be written two ways (and named by
  // two key ids, which hash the encoded string)
  it.each`
    label                                   | value
    ${'padding'}                            | ${'-_8='}
    ${'standard base64 characters'}         | ${'+/8'}
    ${'unused bits that are not zero'}      | ${'-_9'}
    ${'whitespace'}                         | ${'-_8 '}
    ${'a length no byte string encodes to'} | ${'AAAAA'}
  `('rejects $label', ({ value }: { value: string }) => {
    expect(() => base64.decode(value)).toThrow()
  })

  it('detects base64url strings', () => {
    expect(base64.detect('AZaz09-_')).toBe(true)
    expect(base64.detect('a+b')).toBe(false)
    expect(base64.detect('')).toBe(false)
  })
})
