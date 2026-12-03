import sodium from 'libsodium-wrappers-sumo'
import { type Base64 } from '../types.js'

/**
 * URL-safe base64 without padding (RFC 4648 §5), for strings that programs read: keys,
 * ciphertexts, signatures, hashes and ids. Decoding is strict: it rejects padding, characters
 * outside the alphabet and unused bits that are not zero, so each byte string has exactly one
 * encoding. Encoding and decoding take time in proportion to the length.
 */
const variant = () => sodium.base64_variants.URLSAFE_NO_PADDING

export const base64 = {
  encode: (bytes: Uint8Array) => sodium.to_base64(bytes, variant()) as Base64,
  decode: (s: string): Uint8Array => sodium.from_base64(s, variant()),
  detect: (s: string): s is Base64 => /^[\w-]+$/.test(s),
}
