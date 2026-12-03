import { keyToBytes } from '@localfirst/crypto'
import { describe, expect, it } from 'vitest'
import { append, createGraph, getHead } from 'graph/index.js'
import { createKeyset } from 'keyset/createKeyset.js'
import { keyId } from 'keyset/keyId.js'
import { createKeyring } from 'keyset/createKeyring.js'
import { redactKeys } from 'keyset/redactKeys.js'
import { createTestSigner } from 'util/testing/setup.js'

describe('keyId', () => {
  const keys = createKeyset({ type: 'TEAM', name: 'TEAM' }, 'key id test seed')

  it('is a 32-byte hash of the encryption public key, whatever form the keys are in', () => {
    const id = keyId(keys)
    expect(keyToBytes(id)).toHaveLength(32)
    expect(keyId(redactKeys(keys))).toBe(id)
    expect(keyId(keys.encryption.publicKey)).toBe(id)
  })

  it('differs between keysets and generations', () => {
    const other = createKeyset({ type: 'TEAM', name: 'TEAM' }, 'another key id test seed')
    expect(keyId(other)).not.toBe(keyId(keys))
  })

  it('indexes keyrings', () => {
    const other = createKeyset({ type: 'ROLE', name: 'ADMIN' })
    const keyring = createKeyring([keys, other])
    expect(Object.keys(keyring).sort()).toEqual([keyId(keys), keyId(other)].sort())
    expect(keyring[keyId(other)]).toBe(other)
  })

  it('names the keys a link is encrypted with; links carry no public keys', () => {
    const alice = createTestSigner('key-id-alice')
    const graph = append({
      graph: createGraph<any>({ signer: alice, name: 'key ids', keys }),
      action: { type: 'DATA', payload: 1 },
      signer: alice,
      keys,
    })
    const link = graph.encryptedLinks[getHead(graph)[0].hash]
    expect(Object.keys(link).sort()).toEqual(['encryptedBody', 'keyId', 'signature'])
    expect(link.keyId).toBe(keyId(keys))
  })
})
