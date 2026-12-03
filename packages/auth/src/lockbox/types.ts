import { type KeyMetadata } from '@localfirst/crdx'
import { isBase64KeyOfLength, type Base64 } from '@localfirst/crypto'
import { isLockboxManifestSnapshot } from './snapshot.js'

export const KEY_MANIFEST_VERSION = 2 as const

/** Public metadata that identifies a lockbox recipient: its scope, generation and `keyId`. */
export type RecipientManifest = KeyMetadata & {
  keyId: Base64
}

/** A versioned commitment to every security-relevant field of the encrypted keyset. */
export type KeyManifest = RecipientManifest & {
  version: typeof KEY_MANIFEST_VERSION
  commitment: Base64
}

export const isRecipientManifest = (value: unknown): value is RecipientManifest => {
  if (!isRecord(value)) return false
  if (!hasExactKeys(value, ['type', 'name', 'generation', 'keyId'])) return false

  return metadataIsValid(value) && isBase64KeyOfLength(value.keyId, 32)
}

export const isKeyManifest = (value: unknown): value is KeyManifest => {
  if (!isRecord(value)) return false
  if (validatedManifests.has(value)) return true
  if (!hasExactKeys(value, ['type', 'name', 'generation', 'keyId', 'version', 'commitment'])) {
    return false
  }

  const valid =
    metadataIsValid(value) &&
    isBase64KeyOfLength(value.keyId, 32) &&
    value.version === KEY_MANIFEST_VERSION &&
    isBase64KeyOfLength(value.commitment, 32)
  // Reuse structure only for our complete immutable snapshots. Scope and action authorization
  // are evaluated by callers against their current state, even when this fact is reused.
  if (valid && isLockboxManifestSnapshot(value)) validatedManifests.add(value)
  return valid
}

const validatedManifests = new WeakSet<Record<string, unknown>>()

export type Lockbox = {
  /** Manifest for the keyset that can open this lockbox (the lockbox recipient's keys) */
  recipient: RecipientManifest

  /** Manifest for the keyset that is in this lockbox (the lockbox contents) */
  contents: KeyManifest

  /** The keyset, encrypted with `kem.encryptBytes` to the recipient's X-Wing public key */
  encryptedPayload: Uint8Array
}

const metadataIsValid = (value: Record<string, unknown>) =>
  typeof value.type === 'string' &&
  value.type.length > 0 &&
  typeof value.name === 'string' &&
  value.name.length > 0 &&
  typeof value.generation === 'number' &&
  Number.isSafeInteger(value.generation) &&
  value.generation >= 0

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)

const hasExactKeys = (value: Record<string, unknown>, expected: string[]) => {
  const actual = Object.keys(value)
  return actual.length === expected.length && expected.every(key => Object.hasOwn(value, key))
}
