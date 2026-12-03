import sodium from 'libsodium-wrappers-sumo'
import { pack, unpack } from 'msgpackr'
import { isValidKemKeypair } from './keypairValidation.js'
import { stretch } from './stretch.js'
import { DecryptError, type Base64, type Payload } from './types.js'
import { base64, keyToBytes, keypairToBase64 } from './util/index.js'

/**
 * Post-quantum public-key encryption: an X-Wing KEM (ML-KEM-768 combined with X25519) followed by
 * XChaCha20-Poly1305. A box can only be opened by someone who can break both ML-KEM-768 and
 * X25519, so a box recorded today stays closed if X25519 alone is broken later.
 *
 * Like a sealed box, there is no sender key: anyone can encrypt to a public key, and the box does
 * not say who made it. Sign the payload if the recipient needs to know.
 *
 * References:
 *  - X-Wing: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
 *  - libsodium: https://libsodium.gitbook.io/doc/public-key_cryptography/kem
 */

/**
 * Key-derivation contexts. These are stable wire constants: changing a value makes every key
 * derived from a seed, or every box made under it, unreadable.
 */

/** Derives an X-Wing seed from a stretched seed, so it differs from the X25519 key of `asymmetric.keyPair(seed)`. */
export const KEM_SEED_CONTEXT = 'lf/crypto/xwing-seed'

/** Derives a box's XChaCha20-Poly1305 key from the X-Wing shared secret. */
export const KEM_BOX_CONTEXT = 'lf/crypto/xwing-box/v1'

/** The packed form of a box. */
export type KemCipher = {
  /** The X-Wing ciphertext (1,120 bytes) that carries the box's key to the recipient. */
  kemCiphertext: Uint8Array
  /** XChaCha20-Poly1305 nonce (24 bytes) */
  nonce: Uint8Array
  /** XChaCha20-Poly1305 ciphertext of the msgpack-encoded payload, authenticated together with `kemCiphertext` */
  message: Uint8Array
}

/**
 * @returns An X-Wing key pair, encoded as base64url strings. The public key is 1,216 bytes and the
 * secret key 32 bytes. X-Wing keys can only be used with `kem.encrypt` and `kem.decrypt`; they
 * cannot be used with `asymmetric` or `signatures`, and vice versa.
 */
const keyPair = (
  /** (optional) If provided, the key pair is derived from this seed. As with `asymmetric.keyPair`, an empty seed gives a random key pair. */
  seed?: string
) => {
  if (!seed) return keypairToBase64(sodium.crypto_kem_xwing_keypair())

  const xwingSeed = sodium.crypto_generichash(
    sodium.crypto_kem_xwing_SEEDBYTES,
    KEM_SEED_CONTEXT,
    stretch(seed)
  )
  const keypair = sodium.crypto_kem_xwing_seed_keypair(xwingSeed)
  sodium.memzero(xwingSeed)
  return keypairToBase64(keypair)
}

/** The XChaCha20-Poly1305 key for a box, derived from its X-Wing shared secret. */
const boxKey = (sharedSecret: Uint8Array) => {
  const key = sodium.crypto_generichash(
    sodium.crypto_aead_xchacha20poly1305_ietf_KEYBYTES,
    KEM_BOX_CONTEXT,
    sharedSecret
  )
  sodium.memzero(sharedSecret)
  return key
}

/**
 * Encrypts a string or object to an X-Wing public key.
 * @returns The box, encoded in msgpack format
 * @see kem.decryptBytes
 */
const encryptBytes = ({
  secret,
  recipientPublicKey,
}: {
  /** The plaintext to encrypt */
  secret: Payload
  /** The recipient's X-Wing public key */
  recipientPublicKey: Base64
}): Uint8Array => {
  const { ciphertext: kemCiphertext, sharedSecret } = sodium.crypto_kem_xwing_enc(
    keyToBytes(recipientPublicKey)
  )
  const key = boxKey(sharedSecret)
  const nonce = sodium.randombytes_buf(sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES)
  const message = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
    pack(secret),
    kemCiphertext,
    null,
    nonce,
    key
  )
  sodium.memzero(key)
  const cipher: KemCipher = { kemCiphertext, nonce, message }
  return pack(cipher)
}

/**
 * Opens a box made by `kem.encryptBytes`.
 * @returns The original object or plaintext
 * @throws DecryptError if the box is malformed, was altered, or was made for a different key
 * @see kem.encryptBytes
 */
const decryptBytes = ({
  cipher,
  recipientSecretKey,
}: {
  /** The box, encoded in msgpack format */
  cipher: Uint8Array
  /** The recipient's X-Wing secret key */
  recipientSecretKey: Base64
}): Payload => {
  const { kemCiphertext, nonce, message } = unpackCipher(cipher)

  // X-Wing decapsulation never fails: a wrong key or an altered ciphertext yields an unrelated
  // shared secret, and the AEAD check below rejects the box.
  const key = boxKey(sodium.crypto_kem_xwing_dec(kemCiphertext, keyToBytes(recipientSecretKey)))
  let plaintext: Uint8Array
  try {
    plaintext = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(
      null,
      message,
      kemCiphertext,
      nonce,
      key
    )
  } catch (error) {
    throw new DecryptError('X-Wing box cannot be opened with this key', { cause: error })
  } finally {
    sodium.memzero(key)
  }

  return unpack(plaintext)
}

/**
 * Encrypts a string or object to an X-Wing public key.
 * @returns The box, encoded in msgpack format as a base64url string
 * @see kem.decrypt
 */
const encrypt = (args: { secret: Payload; recipientPublicKey: Base64 }): Base64 =>
  base64.encode(encryptBytes(args))

/**
 * Opens a box made by `kem.encrypt`.
 * @returns The original object or plaintext
 * @see kem.encrypt
 */
const decrypt = ({
  cipher,
  recipientSecretKey,
}: {
  /** The box, encoded in msgpack format as a base64url string */
  cipher: Base64
  /** The recipient's X-Wing secret key */
  recipientSecretKey: Base64
}): Payload => decryptBytes({ cipher: keyToBytes(cipher), recipientSecretKey })

const unpackCipher = (cipher: Uint8Array): KemCipher => {
  let unpacked: unknown
  try {
    unpacked = unpack(cipher)
  } catch (error) {
    throw new DecryptError('Malformed X-Wing box', { cause: error })
  }

  const { kemCiphertext, nonce, message } = (unpacked ?? {}) as Partial<KemCipher>
  if (
    !isBytes(kemCiphertext, sodium.crypto_kem_xwing_CIPHERTEXTBYTES) ||
    !isBytes(nonce, sodium.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES) ||
    !isBytes(message)
  ) {
    throw new DecryptError('Malformed X-Wing box')
  }

  return { kemCiphertext, nonce, message }
}

const isBytes = (value: unknown, length?: number): value is Uint8Array =>
  value instanceof Uint8Array && (length === undefined || value.length === length)

export const kem = {
  keyPair,
  keyPairIsValid: isValidKemKeypair,
  encryptBytes,
  decryptBytes,
  encrypt,
  decrypt,
}
