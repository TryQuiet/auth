import {
  append,
  createKeyring,
  createKeyset,
  decryptLink,
  keyId,
  verifyLinkSignature,
} from '@localfirst/crdx'
import { DecryptError } from '@localfirst/crypto'
import { ADMIN } from 'role/index.js'
import type { TeamAction, TeamGraph } from 'team/types.js'
import { KeyType } from 'util/index.js'
import { setup } from 'util/testing/index.js'
import { describe, expect, it } from 'vitest'
import { expectRejectedEverywhere, forgedSigner } from './forgeHelpers.js'

/**
 * Where the security boundary actually is.
 *
 * Links are encrypted with the team's symmetric key, and all a link says in plaintext about its
 * encryption is a `keyId` (a hash of the team's public key). So *constructing* a link that a member
 * will even decrypt takes the team's secret key: an outsider who has only seen the serialized graph
 * — an invitee who was handed it before joining, a relay — can't build one.
 *
 * (Until links moved off `crypto_box`, they could. The team's public key was on every link as
 * `recipientPublicKey`, and anyone could encrypt to it with a sender key of their own.)
 *
 * Holding the team keys doesn't let anyone land a link, though: every current and former member
 * holds them. Acceptance is a signature check against a registered key, which the other tests here
 * cover for insiders.
 */
describe('forged authorship — the non-member construction bar', () => {
  it('a non-member cannot build a link the team will decrypt', () => {
    const { alice, bob, eve } = setup('alice', 'bob', { user: 'eve', admin: false })
    const teamKeys = alice.team.teamKeys()

    // All the graph says about the team's keys is their key id. There is no key on it to encrypt to.
    const [anyHash] = alice.team.graph.head
    const published = alice.team.graph.encryptedLinks[anyHash]
    expect(Object.keys(published).sort()).toEqual(['encryptedBody', 'keyId', 'signature'])
    expect(published.keyId).toBe(keyId(teamKeys))

    // The outsider's keys have never been near this team.
    const attackerKeys = createKeyset({ type: KeyType.DEVICE, name: 'outsider' }, 'outsider-seed')
    const outsiderGraphKeys = createKeyset({ type: KeyType.TEAM, name: KeyType.TEAM }, 'outsider')

    const forged = append({
      graph: alice.team.graph,
      action: {
        type: 'ADD_MEMBER_ROLE',
        payload: { userId: eve.userId, roleName: ADMIN },
      } as TeamAction,
      signer: forgedSigner(alice.deviceId, attackerKeys),
      keys: outsiderGraphKeys,
    }) as TeamGraph
    const [forgedHash] = forged.head
    const forgedLink = forged.encryptedLinks[forgedHash]

    // Labelled with the outsider's own key id, no member has keys for it.
    expect(() => decryptLink(forgedLink, createKeyring(teamKeys))).toThrow(
      "don't have the correct keyset"
    )
    expectRejectedEverywhere({ forged, teamKeys, peers: [alice, bob], message: /correct keyset/ })

    // Relabelled with the team's key id, it fails to decrypt.
    forgedLink.keyId = keyId(teamKeys)
    expect(() => decryptLink(forgedLink, createKeyring(teamKeys))).toThrow(DecryptError)
    expectRejectedEverywhere({ forged, teamKeys, peers: [alice, bob], message: /Invalid tag/ })

    expect(alice.team.memberIsAdmin(eve.userId)).toBe(false)
  })

  it('cannot be accepted when signed by someone else, even by a holder of the team keys', () => {
    const { alice, bob, eve } = setup('alice', 'bob', { user: 'eve', admin: false })

    // Anyone who has ever been on the team holds the team keys, so this link decrypts cleanly.
    const attackerKeys = createKeyset({ type: KeyType.DEVICE, name: 'outsider' }, 'outsider-seed')
    const forged = append({
      graph: alice.team.graph,
      action: {
        type: 'ADD_MEMBER_ROLE',
        payload: { userId: eve.userId, roleName: ADMIN },
      } as TeamAction,

      // Claim 👩🏾 Alice's device — its id is knowable to anyone who has ever held the decrypted
      // graph — and sign with keys that are nobody's.
      signer: forgedSigner(alice.deviceId, attackerKeys),
      keys: alice.team.teamKeys(),
    }) as TeamGraph

    const [forgedHash] = forged.head
    const recovered = decryptLink(forged.encryptedLinks[forgedHash], alice.team.teamKeys())
    expect(recovered.body.signer.id).toBe(alice.deviceId)

    // The signature is real — it just belongs to the wrong key. There is something on the link that
    // only Alice could have made, and this isn't it.
    expect(
      verifyLinkSignature({
        hash: recovered.hash,
        signature: recovered.signature,
        publicKey: attackerKeys.signature.publicKey,
      })
    ).toBe(true)
    expect(
      verifyLinkSignature({
        hash: recovered.hash,
        signature: recovered.signature,
        publicKey: alice.device.keys.signature.publicKey,
      })
    ).toBe(false)

    expectRejectedEverywhere({
      forged,
      teamKeys: alice.team.teamKeys(),
      peers: [alice, bob],
      message: /signature does not verify/,
    })

    expect(alice.team.memberIsAdmin(eve.userId)).toBe(false)
  })

  it('cannot be accepted when the attacker invents an identity of their own', () => {
    const { alice, bob } = setup('alice', 'bob')

    // Rather than impersonating anybody, the attacker signs as itself with a self-consistent id —
    // the fingerprint really is of the key it signs with. Being internally consistent is not the
    // same as being registered: a team's members are the ones its graph says they are.
    const attackerKeys = createKeyset({ type: KeyType.DEVICE, name: 'outsider' }, 'outsider-seed')

    const forged = append({
      graph: alice.team.graph,
      action: { type: 'ADD_ROLE', payload: { roleName: 'managers' } } as TeamAction,
      signer: forgedSigner('an-id-of-my-own-choosing', attackerKeys),
      keys: alice.team.teamKeys(),
    }) as TeamGraph

    expectRejectedEverywhere({
      forged,
      teamKeys: alice.team.teamKeys(),
      peers: [alice, bob],
      message: /is not registered on this team/,
    })
  })

  it('CONTROL: the same link built the same way, but signed by a registered device, is accepted', () => {
    const { alice, bob } = setup('alice', 'bob')

    // Nothing about building a link outside the Team API is itself suspect — Alice's own device
    // does exactly this below and it lands. The signature is the only thing that ever mattered.
    const honest = append({
      graph: alice.team.graph,
      action: { type: 'ADD_ROLE', payload: { roleName: 'managers' } } as TeamAction,
      signer: alice.signer,
      keys: alice.team.teamKeys(),
    }) as TeamGraph

    bob.team.merge(honest)
    expect(bob.team.hasRole('managers')).toBe(true)
  })
})
