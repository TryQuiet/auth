import { base64, hash, hashBytes, type Base64 } from '@localfirst/crypto'
import { HashPurpose } from 'util/index.js'

/**
 * Takes two seeds (in this case, provided by each of two peers that are connecting) and
 * deterministically derives a shared key.
 */
export const deriveSharedKey = <T extends Base64 | Uint8Array>(a: T, b: T): T => {
  const aBytes: Uint8Array = typeof a === 'string' ? base64.decode(a) : a
  const bBytes: Uint8Array = typeof b === 'string' ? base64.decode(b) : b
  const concatenatedSeeds = [aBytes, bBytes]
    .sort(byteArraySortComparator) // Ensure that the seeds are in a predictable order
    .reduce((result, seed) => new Uint8Array([...result, ...seed]), new Uint8Array()) // Concatenate

  const hashFn = typeof a === 'string' ? hash : hashBytes
  return hashFn(HashPurpose.SHARED_KEY, concatenatedSeeds) as T
}

const byteArraySortComparator = (a: Uint8Array, b: Uint8Array) => {
  const aString = a.toString()
  const bString = b.toString()
  if (aString < bString) return -1
  if (aString > bString) return 1
  return 0
}
