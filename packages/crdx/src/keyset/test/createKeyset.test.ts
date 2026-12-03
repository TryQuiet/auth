import { asymmetric, base64, kem, keyToBytes, signatures } from '@localfirst/crypto'
import { describe, expect, it } from 'vitest'
import { EPHEMERAL_SCOPE } from 'constants.js'
import { createKeyset } from 'keyset/createKeyset.js'
import { KeyType } from 'keyset/types.js'

const { USER } = KeyType

describe('create', () => {
  it('returns keys with the expected lengths', () => {
    const keys = createKeyset(EPHEMERAL_SCOPE)

    const { signature, encryption } = keys

    // signature keys look right
    expect(keyToBytes(signature.publicKey)).toHaveLength(32)
    expect(keyToBytes(signature.secretKey)).toHaveLength(64)

    // encryption keys are X-Wing keys
    expect(keyToBytes(encryption.publicKey)).toHaveLength(1216)
    expect(keyToBytes(encryption.secretKey)).toHaveLength(32)
    expect(kem.keyPairIsValid(encryption)).toBe(true)
  })

  it('encodes every key as base64url', () => {
    const { signature, encryption, secretKey } = createKeyset(EPHEMERAL_SCOPE)
    for (const key of [
      signature.publicKey,
      signature.secretKey,
      encryption.publicKey,
      encryption.secretKey,
      secretKey,
    ]) {
      expect(base64.detect(key)).toBe(true)
    }

    // 1,216 bytes in base64url, rather than 1,660 or so characters in base58
    expect(encryption.publicKey).toHaveLength(1622)
  })

  it('returns keys with the expected metadata', () => {
    const keys = createKeyset({ type: USER, name: 'alice' })

    expect(keys.type).toEqual(USER)
    expect(keys.name).toEqual('alice')
  })

  it('produces working signature keys', () => {
    const keys = createKeyset(EPHEMERAL_SCOPE)
    const { secretKey, publicKey } = keys.signature

    // Alice signs a message
    const payload = 'si vis frumenti, necesse est plantandi frumentum'
    const context = 'test/keyset'
    const signature = signatures.sign(payload, secretKey, context)

    // Bob checks it
    const isLegit = signatures.verify({ payload, signature, publicKey, context })
    expect(isLegit).toBe(true)
  })

  it('produces working keys for X-Wing encryption', () => {
    const bob = createKeyset({ type: USER, name: 'bob' }).encryption
    const eve = createKeyset({ type: USER, name: 'eve' }).encryption

    const message = 'The dolphin leaps at twilight'

    // Anyone encrypts a message for Bob
    const encrypted = kem.encryptBytes({ secret: message, recipientPublicKey: bob.publicKey })

    // Bob decrypts it; Eve can't
    expect(kem.decryptBytes({ cipher: encrypted, recipientSecretKey: bob.secretKey })).toEqual(
      message
    )
    expect(() =>
      kem.decryptBytes({ cipher: encrypted, recipientSecretKey: eve.secretKey })
    ).toThrow()
  })

  it('no longer produces X25519 keys', () => {
    const { encryption } = createKeyset({ type: USER, name: 'alice' })
    expect(asymmetric.keyPairIsValid(encryption)).toBe(false)
  })

  it('derives the same keys from the same seed', () => {
    const a = createKeyset({ type: USER, name: 'alice' }, 'a seed')
    const b = createKeyset({ type: USER, name: 'alice' }, 'a seed')
    const c = createKeyset({ type: USER, name: 'alice' }, 'another seed')
    expect(a).toEqual(b)
    expect(c.encryption.publicKey).not.toEqual(a.encryption.publicKey)
  })
})
