import { keyId, type Keyset, type KeysetWithSecrets } from '@localfirst/crdx'
import { truncateHashes } from '@localfirst/shared'

export const keysetSummary = (keyset: Keyset | KeysetWithSecrets) => {
  const { name, generation } = keyset
  return `${name}(${truncateHashes(keyId(keyset))})#${generation}`
}
