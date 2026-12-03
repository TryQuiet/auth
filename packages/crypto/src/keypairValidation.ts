import sodium from 'libsodium-wrappers-sumo'
import { type Base64, type Base64Keypair } from './types.js'
import { keyToBytes } from './util/index.js'

/** Returns whether a value is a base64url-encoded byte string of exactly the requested length. */
export const isBase64KeyOfLength = (value: unknown, expectedLength: number): value is Base64 => {
  if (typeof value !== 'string') return false

  try {
    return keyToBytes(value).length === expectedLength
  } catch {
    return false
  }
}

/**
 * Verifies both the encoded lengths and the public/secret correspondence of a Curve25519
 * encryption keypair.
 */
export const isValidEncryptionKeypair = (value: unknown): value is Base64Keypair => {
  if (!isRecord(value)) return false
  if (!hasExactKeys(value, ['publicKey', 'secretKey'])) return false
  if (!isBase64KeyOfLength(value.publicKey, sodium.crypto_box_PUBLICKEYBYTES)) return false
  if (!isBase64KeyOfLength(value.secretKey, sodium.crypto_box_SECRETKEYBYTES)) return false

  const publicKey = keyToBytes(value.publicKey)
  const derivedPublicKey = sodium.crypto_scalarmult_base(keyToBytes(value.secretKey))
  return sodium.memcmp(publicKey, derivedPublicKey)
}

/**
 * Verifies both the encoded lengths and the public/secret correspondence of an Ed25519 signature
 * keypair. Re-deriving the complete keypair from the secret seed checks both halves of libsodium's
 * 64-byte secret-key representation; merely extracting its embedded public key would not.
 */
export const isValidSignatureKeypair = (value: unknown): value is Base64Keypair => {
  if (!isRecord(value)) return false
  if (!hasExactKeys(value, ['publicKey', 'secretKey'])) return false
  if (!isBase64KeyOfLength(value.publicKey, sodium.crypto_sign_PUBLICKEYBYTES)) return false
  if (!isBase64KeyOfLength(value.secretKey, sodium.crypto_sign_SECRETKEYBYTES)) return false

  const publicKey = keyToBytes(value.publicKey)
  const secretKey = keyToBytes(value.secretKey)
  const seed = secretKey.slice(0, sodium.crypto_sign_SEEDBYTES)
  const derived = sodium.crypto_sign_seed_keypair(seed)

  return sodium.memcmp(publicKey, derived.publicKey) && sodium.memcmp(secretKey, derived.privateKey)
}

/**
 * Verifies both the encoded lengths and the public/secret correspondence of an X-Wing keypair. The
 * X-Wing secret key is the 32-byte seed the whole keypair is expanded from, so re-deriving the
 * public key from it checks both halves (ML-KEM-768 and X25519).
 */
export const isValidKemKeypair = (value: unknown): value is Base64Keypair => {
  if (!isRecord(value)) return false
  if (!hasExactKeys(value, ['publicKey', 'secretKey'])) return false
  if (!isBase64KeyOfLength(value.publicKey, sodium.crypto_kem_xwing_PUBLICKEYBYTES)) return false
  if (!isBase64KeyOfLength(value.secretKey, sodium.crypto_kem_xwing_SECRETKEYBYTES)) return false

  const derived = sodium.crypto_kem_xwing_seed_keypair(keyToBytes(value.secretKey))
  const matches = sodium.memcmp(keyToBytes(value.publicKey), derived.publicKey)
  sodium.memzero(derived.privateKey)
  return matches
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

const hasExactKeys = (value: Record<string, unknown>, expected: string[]) => {
  const actual = Object.keys(value)
  return actual.length === expected.length && expected.every(key => Object.hasOwn(value, key))
}
