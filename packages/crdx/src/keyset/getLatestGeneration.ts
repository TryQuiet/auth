import type { Keyring, KeysetWithSecrets } from './types.js'

export const getLatestGeneration = (keyring: Keyring) => {
  let latest: KeysetWithSecrets | undefined

  for (const id in keyring) {
    const keyset = keyring[id]
    if (latest === undefined || keyset.generation > latest.generation) {
      latest = keyset
    }
  }

  return latest
}
