import { hash, type Base64 } from '@localfirst/crypto'
import { HashPurpose } from 'constants.js'
import type { Keyset, KeysetWithSecrets } from './types.js'

const ids = new Map<string, Base64>()

/**
 * The name a keyset goes by in links, lockboxes and keyrings: a 32-byte hash of its encryption
 * public key. An X-Wing public key is 1,216 bytes, too large to repeat in every link and lockbox,
 * so it is only stored where something has to be encrypted to it.
 */
export const keyId = (
  /** A keyset, a public keyset, or an encryption public key */
  keys: KeysetWithSecrets | Keyset | string
): Base64 => {
  const publicKey =
    typeof keys === 'string'
      ? keys
      : typeof keys.encryption === 'string'
        ? keys.encryption
        : keys.encryption.publicKey
  let id = ids.get(publicKey)
  if (id === undefined) {
    id = hash(HashPurpose.KEY_ID, publicKey)
    // Bounded: forget the oldest entry once full
    const oldest = ids.keys().next()
    if (ids.size >= 4096 && !oldest.done) ids.delete(oldest.value)
    ids.set(publicKey, id)
  }

  return id
}
