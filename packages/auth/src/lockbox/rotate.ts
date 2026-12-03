import { type Keyset, type KeysetWithSecrets } from '@localfirst/crdx'
import { create } from 'lockbox/create.js'
import { type Lockbox } from 'lockbox/types.js'
import { assertScopesMatch } from 'util/index.js'

/**
 * "Rotating" a lockbox means replacing the keys it contains with new ones.
 *
 * For example, if the admin keys are compromised, we'll need to come up with a new set of keys;
 * then we'll need to find every lockbox that contained the old keys, and make a replacement lockbox
 * for each one, containing the new keys.
 *
 * ```js
 * const newAdminKeys = createKeyset({ type: ROLE, name: ADMIN })
 * const newAdminLockboxForAlice = lockbox.rotate(adminLockboxForAlice, newAdminKeys)
 * ```
 */
export const rotate = ({ oldLockbox, newContents, recipientKeys }: rotateParameters): Lockbox => {
  // Make sure the new keys have the same scope as the old ones
  assertScopesMatch(newContents, oldLockbox.contents)

  // The recipient keys must be for the same scope as the old lockbox's recipient
  assertScopesMatch(oldLockbox.recipient, recipientKeys)

  // The new keys have the next generation index
  newContents.generation = oldLockbox.contents.generation + 1

  // Make a new lockbox for the same recipient, but containing the new keys
  return create(newContents, recipientKeys)
}

type rotateParameters = {
  oldLockbox: Lockbox
  newContents: KeysetWithSecrets
  /** The recipient's current keys. A lockbox only names its recipient, so it can't be re-encrypted from the lockbox alone. */
  recipientKeys: Keyset | KeysetWithSecrets
}
