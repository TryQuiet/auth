import { describe, expect, it, vi } from 'vitest'
import { base64 } from './base64.js'
import { isBase64KeyOfLength } from '../keypairValidation.js'

describe('security candidate PoCs: key validation', () => {
  // Decoding is linear for base64url, so an oversized value is cheap to reject. (Under base58,
  // whose decoding grows with the square of the length, this was a way to burn CPU.)
  it('decodes an oversized value before rejecting its decoded length', () => {
    const decode = vi.spyOn(base64, 'decode')
    const oversized = '1'.repeat(100_000)

    try {
      expect(isBase64KeyOfLength(oversized, 32)).toBe(false)
      expect(decode).toHaveBeenCalledWith(oversized)
    } finally {
      decode.mockRestore()
    }
  })
})
