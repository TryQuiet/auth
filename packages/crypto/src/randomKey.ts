import sodium from 'libsodium-wrappers-sumo'
import { base64 } from './util/index.js'
import { type Base64 } from 'types.js'

/** Returns an unpredictable key with the given length (32 bytes by default), as a byte array. */
export const randomKeyBytes = (length = 32) => sodium.randombytes_buf(length)

/**
 * Returns an unpredictable key with the given length (16 characters by default), as a base64url
 * string. Every character carries 6 random bits.
 */
export const randomKey = (length = 16) =>
  // `length` bytes encode to more than `length` characters
  base64.encode(randomKeyBytes(length)).slice(0, length) as Base64
