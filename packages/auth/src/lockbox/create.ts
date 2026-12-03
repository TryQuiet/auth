import { keyId, type Keyset, type KeysetWithSecrets, redactKeys } from '@localfirst/crdx'
import { kem } from '@localfirst/crypto'
import { keysetCommitment } from 'lockbox/keysetCommitment.js'
import { KEY_MANIFEST_VERSION, type Lockbox } from 'lockbox/types.js'
import { assertValidKeyset, isValidKeyset, isValidPublicKeyset } from 'lockbox/validateKeyset.js'

/**
 * Creates a new lockbox that can be opened using the recipient's secret key. The contents are
 * encrypted with `kem` to the recipient's X-Wing public key. A lockbox names its recipient and
 * contents only by key id, so the recipient must be given as keys, not as another lockbox's
 * manifest.
 */
export const create = (
  contents: KeysetWithSecrets,
  recipientKeys: KeysetWithSecrets | Keyset
): Lockbox => {
  assertValidKeyset(contents, 'The lockbox contents must be a valid keyset')
  if (!isValidKeyset(recipientKeys) && !isValidPublicKeyset(recipientKeys)) {
    throw new Error('The lockbox recipient keys are invalid')
  }

  const recipient = redactKeys(recipientKeys)
  return {
    recipient: {
      type: recipient.type,
      name: recipient.name,
      generation: recipient.generation,
      keyId: keyId(recipient),
    },
    contents: {
      type: contents.type,
      name: contents.name,
      generation: contents.generation,
      keyId: keyId(contents),
      version: KEY_MANIFEST_VERSION,
      commitment: keysetCommitment(contents),
    },
    encryptedPayload: kem.encryptBytes({
      secret: contents,
      recipientPublicKey: recipient.encryption,
    }),
  }
}
