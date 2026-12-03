import { readFileSync } from 'node:fs'
import sodium from 'libsodium-wrappers-sumo'
import { pack, unpack } from 'msgpackr'
import { describe, expect, test } from 'vitest'
import {
  DecryptError,
  KEM_BOX_CONTEXT,
  KEM_SEED_CONTEXT,
  asymmetric,
  base64,
  kem,
  keyToBytes,
  stretch,
  type KemCipher,
} from '../index.js'

type Vector = Record<'seed' | 'sk' | 'pk' | 'eseed' | 'ct' | 'ss', string>
const { vectors } = JSON.parse(
  readFileSync(new URL('fixtures/xwing-draft-11.json', import.meta.url), 'utf8')
) as { vectors: Vector[] }

const hex = (h: string) => sodium.from_hex(h)
const plaintext = 'The leopard pounces at noon'
const zalgoText = 'ẓ̴̇a̷̰̚l̶̥͑g̶̼͂o̴̅͜ ̸̻̏í̴͜s̵̜͠ ̴̦̃u̸̼̎p̵̘̔o̵̦͑ǹ̵̰ ̶̢͘u̵̇ͅș̷̏'

/** Re-packs a box after changing one of its fields. */
const alter = (cipher: Uint8Array, change: (c: KemCipher) => void) => {
  const unpacked = unpack(cipher) as KemCipher
  const copy: KemCipher = {
    kemCiphertext: new Uint8Array(unpacked.kemCiphertext),
    nonce: new Uint8Array(unpacked.nonce),
    message: new Uint8Array(unpacked.message),
  }
  change(copy)
  return pack(copy)
}

const flip = (bytes: Uint8Array, index: number) => {
  bytes[index] = bytes[index] === 0 ? 1 : 0
}

describe('kem (X-Wing)', () => {
  describe('known answers from the X-Wing specification', () => {
    test.each(vectors.map((v, i) => [i, v] as const))(
      'vector %i: libsodium derives the same keys, ciphertext and shared secret',
      (_i, v) => {
        expect(sodium.to_hex(sodium.crypto_kem_xwing_seed_keypair(hex(v.seed)).publicKey)).toBe(
          v.pk
        )
        const { ciphertext, sharedSecret } = sodium.crypto_kem_xwing_enc_deterministic(
          hex(v.pk),
          hex(v.eseed)
        )
        expect(sodium.to_hex(ciphertext)).toBe(v.ct)
        expect(sodium.to_hex(sharedSecret)).toBe(v.ss)
        expect(sodium.to_hex(sodium.crypto_kem_xwing_dec(hex(v.ct), hex(v.sk)))).toBe(v.ss)
      }
    )

    test.each(vectors.map((v, i) => [i, v] as const))(
      'vector %i: decryptBytes opens a box built by hand from the spec ciphertext',
      (_i, v) => {
        // Built from the documented format, not with encryptBytes: this pins the field names, the
        // key derivation and the associated data that existing boxes depend on.
        const kemCiphertext = hex(v.ct)
        const nonce = new Uint8Array(24).fill(7)
        const key = sodium.crypto_generichash(32, KEM_BOX_CONTEXT, hex(v.ss))
        const message = sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(
          pack({ pizza: 42 }),
          kemCiphertext,
          null,
          nonce,
          key
        )
        const cipher = pack({ kemCiphertext, nonce, message })

        expect(kem.decryptBytes({ cipher, recipientSecretKey: base64.encode(hex(v.sk)) })).toEqual({
          pizza: 42,
        })
      }
    )
  })

  describe('encrypt/decrypt', () => {
    test.each`
      label              | secret
      ${'plain text'}    | ${plaintext}
      ${'empty string'}  | ${''}
      ${'emoji message'} | ${'💩'}
      ${'zalgo text'}    | ${zalgoText}
      ${'object'}        | ${{ foo: 'bar', pizza: 42, bytes: new Uint8Array([1, 2, 3]) }}
    `('round trip: $label', ({ secret }: { secret: unknown }) => {
      const bob = kem.keyPair()
      const eve = kem.keyPair()

      const cipher = kem.encrypt({ secret, recipientPublicKey: bob.publicKey })
      expect(kem.decrypt({ cipher, recipientSecretKey: bob.secretKey })).toEqual(secret)
      expect(() => kem.decrypt({ cipher, recipientSecretKey: eve.secretKey })).toThrow(DecryptError)
    })

    test('two boxes of the same payload share no bytes of key material or nonce', () => {
      const bob = kem.keyPair()
      const first = unpack(
        kem.encryptBytes({ secret: plaintext, recipientPublicKey: bob.publicKey })
      ) as KemCipher
      const second = unpack(
        kem.encryptBytes({ secret: plaintext, recipientPublicKey: bob.publicKey })
      ) as KemCipher

      expect(sodium.to_hex(first.kemCiphertext)).not.toBe(sodium.to_hex(second.kemCiphertext))
      expect(sodium.to_hex(first.nonce)).not.toBe(sodium.to_hex(second.nonce))
    })

    test('a box costs a fixed 1.2 KB on top of its payload', () => {
      const bob = kem.keyPair()
      const secret = { teamKey: base64.encode(sodium.randombytes_buf(32)) }
      const cipher = kem.encryptBytes({ secret, recipientPublicKey: bob.publicKey })
      const overhead = cipher.length - pack(secret).length

      // X-Wing ciphertext 1,120 + nonce 24 + Poly1305 tag 16 + 38 bytes of msgpack framing (field
      // names and length headers, for a payload under 256 bytes)
      expect(overhead).toBe(1120 + 24 + 16 + 38)
    })
  })

  describe('rejects a box that was altered', () => {
    test.each`
      field              | index
      ${'kemCiphertext'} | ${0}
      ${'kemCiphertext'} | ${1088}
      ${'kemCiphertext'} | ${1119}
      ${'nonce'}         | ${0}
      ${'message'}       | ${0}
      ${'message'}       | ${-1}
    `(
      'flipped bit in $field at $index',
      ({ field, index }: { field: keyof KemCipher; index: number }) => {
        // index 1088 is the first byte of the X25519 half of the X-Wing ciphertext
        const bob = kem.keyPair()
        const cipher = kem.encryptBytes({ secret: plaintext, recipientPublicKey: bob.publicKey })
        const altered = alter(cipher, c => {
          flip(c[field], index < 0 ? c[field].length + index : index)
        })

        expect(() =>
          kem.decryptBytes({ cipher: altered, recipientSecretKey: bob.secretKey })
        ).toThrow(DecryptError)
      }
    )

    test('a box re-sealed for another recipient cannot be opened by the original one', () => {
      const bob = kem.keyPair()
      const eve = kem.keyPair()
      const forBob = kem.encryptBytes({ secret: plaintext, recipientPublicKey: bob.publicKey })
      const forEve = kem.encryptBytes({ secret: plaintext, recipientPublicKey: eve.publicKey })
      const spliced = alter(forBob, c => {
        c.kemCiphertext = (unpack(forEve) as KemCipher).kemCiphertext
      })

      expect(() =>
        kem.decryptBytes({ cipher: spliced, recipientSecretKey: bob.secretKey })
      ).toThrow(DecryptError)
    })
  })

  describe('rejects input that is not an X-Wing box', () => {
    const bob = kem.keyPair()
    const box = kem.encryptBytes({ secret: plaintext, recipientPublicKey: bob.publicKey })
    const { kemCiphertext, nonce, message } = unpack(box) as KemCipher

    test.each`
      label                         | cipher
      ${'truncated ciphertext'}     | ${pack({ kemCiphertext: kemCiphertext.slice(1), nonce, message })}
      ${'short nonce'}              | ${pack({ kemCiphertext, nonce: nonce.slice(1), message })}
      ${'missing message'}          | ${pack({ kemCiphertext, nonce })}
      ${'message as a string'}      | ${pack({ kemCiphertext, nonce, message: 'hello' })}
      ${'message shorter than tag'} | ${pack({ kemCiphertext, nonce, message: new Uint8Array(3) })}
      ${'packed null'}              | ${pack(null)}
      ${'random bytes'}             | ${sodium.randombytes_buf(64)}
    `('$label', ({ cipher }: { cipher: Uint8Array }) => {
      expect(() => kem.decryptBytes({ cipher, recipientSecretKey: bob.secretKey })).toThrow(
        DecryptError
      )
    })

    test('an X25519 box from asymmetric.encryptBytes', () => {
      const x25519 = asymmetric.keyPair()
      const cipher = asymmetric.encryptBytes({
        secret: plaintext,
        recipientPublicKey: x25519.publicKey,
      })
      expect(() => kem.decryptBytes({ cipher, recipientSecretKey: bob.secretKey })).toThrow(
        DecryptError
      )
    })

    test('encrypting to an X25519 public key', () => {
      const x25519 = asymmetric.keyPair()
      expect(() =>
        kem.encryptBytes({ secret: plaintext, recipientPublicKey: x25519.publicKey })
      ).toThrow()
    })
  })

  describe('keyPair', () => {
    test('has a 1,216-byte public key and a 32-byte secret key', () => {
      const keys = kem.keyPair()
      expect(keyToBytes(keys.publicKey)).toHaveLength(1216)
      expect(keyToBytes(keys.secretKey)).toHaveLength(32)
      expect(kem.keyPairIsValid(keys)).toBe(true)
    })

    test('is derived from a seed through its own context', () => {
      const seed = 'C3U7T1J7M9gvhFHkDXeWHuAko8bdHd9w1CJKsLEUCVqp'
      const keys = kem.keyPair(seed)

      expect(kem.keyPair(seed)).toEqual(keys)
      expect(kem.keyPair(`${seed}x`).publicKey).not.toBe(keys.publicKey)

      const expected = sodium.crypto_kem_xwing_seed_keypair(
        sodium.crypto_generichash(32, KEM_SEED_CONTEXT, stretch(seed))
      )
      expect(keys.publicKey).toBe(base64.encode(expected.publicKey))
      expect(keys.secretKey).toBe(base64.encode(expected.privateKey))
      expect(sodium.to_hex(sodium.crypto_generichash(32, keyToBytes(keys.publicKey)))).toBe(
        SEEDED_PUBLIC_KEY_HASH
      )
    })

    test('a seed gives an X25519 half that differs from asymmetric.keyPair of the same seed', () => {
      const seed = 'invitation seed shared by both key types'
      const xwingPublicKey = keyToBytes(kem.keyPair(seed).publicKey)
      const x25519Half = xwingPublicKey.slice(1184)

      expect(base64.encode(x25519Half)).not.toBe(asymmetric.keyPair(seed).publicKey)
    })

    test('a seeded key pair opens boxes made for its public key', () => {
      const seed = 'a seed that only the recipient knows'
      const cipher = kem.encrypt({
        secret: plaintext,
        recipientPublicKey: kem.keyPair(seed).publicKey,
      })
      expect(kem.decrypt({ cipher, recipientSecretKey: kem.keyPair(seed).secretKey })).toBe(
        plaintext
      )
    })

    test('an empty seed gives a random key pair, as asymmetric.keyPair does', () => {
      expect(kem.keyPair('').publicKey).not.toBe(kem.keyPair('').publicKey)
      expect(asymmetric.keyPair('').publicKey).not.toBe(asymmetric.keyPair('').publicKey)
    })
  })
})

/**
 * BLAKE2b-256 of the public key `kem.keyPair` derives from the seed in the test above. A change here
 * means seeded X-Wing keys have changed, and anything already encrypted to them is unreadable.
 */
const SEEDED_PUBLIC_KEY_HASH = 'd1cf1a9ee36c83187988d0f295436931d39c0467cf13afe4de73732caa29cbe9'
