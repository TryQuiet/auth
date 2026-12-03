import { base58 } from './base58.js'

export const keyToBytes = (x: string, encoding: Encoding = 'base58'): Uint8Array => {
  if (encoding === 'utf8') {
    return new TextEncoder().encode(x)
  }

  if (encoding === 'base58') {
    return decodeBase58(x)
  }

  // ignore coverage
  throw new Error(`Unknown encoding: ${encoding as string}`)
}

type Encoding = 'base58' | 'utf8'

/**
 * Base58 decoding takes time quadratic in the length of the string. An X-Wing public key is 1,660
 * base58 characters and takes about 1 ms to decode with WebAssembly, and about 28 ms without it (as
 * on iOS); the same few public keys are decoded again every time a keyset is validated or a
 * lockbox is made. So we keep recent decodings of strings in this length range, which holds public
 * keys and short ciphertexts but no secret key (secret keys are at most 64 bytes, 88 characters).
 */
const CACHED_LENGTHS = { min: 128, max: 2048 }
const CACHE_SIZE = 256
const decoded = new Map<string, Uint8Array>()

const decodeBase58 = (x: string): Uint8Array => {
  if (x.length < CACHED_LENGTHS.min || x.length > CACHED_LENGTHS.max) return base58.decode(x)

  let bytes = decoded.get(x)
  if (bytes === undefined) {
    bytes = base58.decode(x)
    const oldest = decoded.keys().next()
    if (decoded.size >= CACHE_SIZE && !oldest.done) decoded.delete(oldest.value)
    decoded.set(x, bytes)
  }

  // A copy, so callers can change or zero what they get
  return Uint8Array.from(bytes)
}
