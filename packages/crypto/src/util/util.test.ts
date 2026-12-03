import { describe, expect, it, vi } from 'vitest'
import { kem } from '../kem.js'
import { signatures } from '../signatures.js'
import { type Base58 } from '../types.js'
import { base58 } from './base58.js'
import { keyToBytes } from './keyToBytes.js'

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
  it('converts a base58 string to bytes', () => {
    const key =
      '5VbnBWz6kBnV2wfJZaPgv81Mj7QtAsPmq3QZgc3zZqbYZEzEdZQ9r24BGZpN6mt6djyr7W2v1eKYnnG3KSHtCD67' as Base58
    const bytes = keyToBytes(key)

    expect(bytes instanceof Uint8Array).toBe(true)
    expect(bytes).toHaveLength(64)
  })

  it('converts a utf8 string to bytes', () => {
    const key = 'abcdef'
    const bytes = keyToBytes(key, 'utf8')

    expect(bytes instanceof Uint8Array).toBe(true)
    expect(bytes).toHaveLength(6)
  })
})

describe('keyToBytes cache', () => {
  it('decodes long keys once, and gives every caller its own copy', () => {
    const { publicKey } = kem.keyPair()
    const decode = vi.spyOn(base58, 'decode')
    try {
      const first = keyToBytes(publicKey)
      first.fill(0)
      const second = keyToBytes(publicKey)
      expect(second).not.toBe(first)
      expect(base58.encode(second)).toBe(publicKey)
      expect(decode).toHaveBeenCalledTimes(1)
    } finally {
      decode.mockRestore()
    }
  })

  it('does not keep secret keys', () => {
    const { secretKey } = signatures.keyPair()
    const decode = vi.spyOn(base58, 'decode')
    try {
      keyToBytes(secretKey)
      keyToBytes(secretKey)
      expect(decode).toHaveBeenCalledTimes(2)
    } finally {
      decode.mockRestore()
    }
  })
})
