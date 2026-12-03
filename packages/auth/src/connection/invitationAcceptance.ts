import type { Keyring, Keyset } from '@localfirst/crdx'
import { INVITATION_ACCEPTANCE, base58, kem, signatures, type Base58 } from '@localfirst/crypto'
import { assert } from '@localfirst/shared'
import type { DeviceWithSecrets, FirstUseDeviceWithSecrets } from 'device/index.js'
import {
  generateStarterKeys,
  invitationClaimDigest,
  type Invitation,
  type InvitationClaim,
  type ProofOfInvitation,
} from 'invitation/index.js'
import type { ServerWithSecrets } from 'server/index.js'
import * as select from 'team/selectors/index.js'
import type { TeamState } from 'team/types.js'
import {
  CONNECTION_PROTOCOL_VERSION,
  type AcceptInvitationPayload,
  type InvitationAcceptanceEnvelope,
} from './message.js'

/**
 * The invitation acceptance is the ACCEPT_INVITATION message an acceptor sends an invitee after
 * verifying their proof of invitation. It delivers the two things the invitee cannot have yet —
 * the serialized team graph and the team keyring — and it is the moment the invitee decides
 * whether to trust a team.
 *
 * No other protocol protection covers this message, and its payload is the team's whole security
 * perimeter. The connection's session encryption only begins after both peers authenticate, which
 * an invitee cannot yet do, so the invitation seed is the only secret the two sides share. The
 * keyring decrypts the graph's link payloads and everything else encrypted at team scope — the
 * team's past, and its future until a rotation — and the graph itself is the complete roster of
 * members, devices, and roles. Before v2 both crossed the wire in plaintext, so wherever transport
 * security ends (the untrusted relay a standard local-first-auth deployment syncs through, or a
 * logged transcript), one observed join yielded permanent read access to the team. And transport
 * encryption, where the application adds it, authenticates a pipe — not who minted the welcome, or
 * for which handshake. The seed itself is a bearer secret (the inviter knows it, and it can leak),
 * so this message is built to prove more than "someone knows the seed":
 *
 * - Confidentiality: the graph and keyring travel only inside an X-Wing (`kem`) ciphertext
 *   encrypted to an ephemeral key derived from the seed; an eavesdropper on the transport learns
 *   nothing but the sender's device id.
 * - Session binding: the encrypted envelope repeats the invitation id, both peers' handshake
 *   nonces, and a digest of the invitee's exact identity claim, so a recorded acceptance cannot
 *   be replayed into another session and cannot stand in for accepting a different identity.
 * - Sender authentication: a `kem` box doesn't say who made it, and the invitation's encryption key
 *   is public on the graph, so the sender signs the ciphertext with its signing key. The envelope
 *   names the sending device, and the invitee requires that device to be active in the very graph
 *   being delivered, and the signature to verify under the signing key that graph registers for it
 *   (`invitationAcceptanceSenderIsActive`).
 * - Strictness: the outer payload and the decrypted envelope must match their schemas exactly —
 *   unknown fields, missing fields, or other versions are rejected outright.
 *
 * `openInvitationAcceptance` checks all of the above. What it deliberately does NOT check is the
 * graph inside the envelope: that is `validateInvitationAcceptance.ts`'s job, and it runs only on
 * envelopes that opened cleanly here.
 */
export const INVITATION_ACCEPTANCE_DOMAIN = 'localfirst-auth/invitation-acceptance' as const
export const INVITATION_ACCEPTANCE_VERSION = CONNECTION_PROTOCOL_VERSION

type AcceptanceSender = DeviceWithSecrets | FirstUseDeviceWithSecrets | ServerWithSecrets

type CreateInvitationAcceptanceOptions = {
  invitation: Invitation
  proof: ProofOfInvitation
  claim: InvitationClaim
  sender: AcceptanceSender
  serializedGraph: Uint8Array
  teamKeyring: Keyring
}

/** Encrypts the graph and team keyring to the ephemeral key derived from the invitation seed. */
export const createInvitationAcceptance = ({
  invitation,
  proof,
  claim,
  sender,
  serializedGraph,
  teamKeyring,
}: CreateInvitationAcceptanceOptions): AcceptInvitationPayload => {
  assert(invitation.id === proof.id, 'Invitation and proof IDs do not match')
  assert(
    typeof invitation.encryptionPublicKey === 'string',
    'Invitation does not contain an encryption key'
  )

  const { id: senderDeviceId, signatureSecretKey } = acceptanceSender(sender)
  const acceptance: InvitationAcceptanceEnvelope = {
    domain: INVITATION_ACCEPTANCE_DOMAIN,
    version: INVITATION_ACCEPTANCE_VERSION,
    invitationId: proof.id,
    invitationKind: claim.invitationKind,
    claimDigest: invitationClaimDigest(proof, claim),
    identityNonce: proof.identityNonce,
    inviteeNonce: proof.inviteeNonce,
    acceptorDeviceId: senderDeviceId,
    serializedGraph,
    teamKeyring,
  }

  const encryptedAcceptance = kem.encryptBytes({
    secret: acceptance,
    recipientPublicKey: invitation.encryptionPublicKey,
  })
  return {
    version: INVITATION_ACCEPTANCE_VERSION,
    senderDeviceId,
    encryptedAcceptance,
    signature: signatures.sign(
      signedAcceptance(senderDeviceId, encryptedAcceptance),
      signatureSecretKey,
      INVITATION_ACCEPTANCE
    ),
  }
}

/** What the sender signs: everything in the outer payload except the signature. */
const signedAcceptance = (senderDeviceId: string, encryptedAcceptance: Uint8Array) => [
  INVITATION_ACCEPTANCE_VERSION,
  senderDeviceId,
  encryptedAcceptance,
]

type OpenInvitationAcceptanceOptions = {
  payload: AcceptInvitationPayload
  invitationSeed: string
  proof: ProofOfInvitation
  claim: InvitationClaim
}

/** Authenticates an acceptance and binds it to the invitee's seed and exact live transcript. */
export const openInvitationAcceptance = ({
  payload,
  invitationSeed,
  proof,
  claim,
}: OpenInvitationAcceptanceOptions): InvitationAcceptanceEnvelope => {
  assertAcceptInvitationPayload(payload)

  const starterKeys = generateStarterKeys(invitationSeed)
  const decrypted = kem.decryptBytes({
    cipher: payload.encryptedAcceptance,
    recipientSecretKey: starterKeys.encryption.secretKey,
  })
  assertInvitationAcceptance(decrypted)

  assert(decrypted.invitationId === proof.id, 'Invitation acceptance ID does not match proof')
  assert(
    decrypted.invitationKind === claim.invitationKind,
    'Invitation acceptance kind does not match claim'
  )
  assert(
    decrypted.claimDigest === invitationClaimDigest(proof, claim),
    'Invitation acceptance claim digest does not match'
  )
  assert(
    decrypted.identityNonce === proof.identityNonce,
    'Invitation acceptance identity nonce does not match'
  )
  assert(
    decrypted.inviteeNonce === proof.inviteeNonce,
    'Invitation acceptance invitee nonce does not match'
  )
  assert(
    decrypted.acceptorDeviceId === payload.senderDeviceId,
    'Invitation acceptance sender ID does not match'
  )

  return decrypted
}

/**
 * Verifies the acceptance's sender against the delivered graph: the device id named inside the
 * encrypted envelope must match the outer payload's sender id, and the payload's signature must
 * verify under the signing key the resolved team state registers for that device or server id.
 *
 * The "one active device" this resolves to is deterministic, not assumed. Ids cannot be chosen to
 * collide (a device or server id is the fingerprint of its own keys), re-registering an existing
 * or tombstoned id is rejected by the `registeredIdsAreUnique` validator, and concurrent
 * registrations of one id — necessarily the same identity — are collapsed deterministically by
 * the membership resolver. If a hostile graph nevertheless presents an ambiguous id,
 * `select.device` throws and this returns false: ambiguity fails closed.
 */
export const invitationAcceptanceSenderIsActive = (
  state: TeamState,
  payload: AcceptInvitationPayload,
  acceptance: InvitationAcceptanceEnvelope
): boolean => {
  if (acceptance.acceptorDeviceId !== payload.senderDeviceId) return false

  const keys = registeredSenderKeys(state, payload.senderDeviceId)
  if (keys === undefined) return false

  return signatures.verify({
    payload: signedAcceptance(payload.senderDeviceId, payload.encryptedAcceptance),
    signature: payload.signature,
    publicKey: keys.signature,
    context: INVITATION_ACCEPTANCE,
  })
}

const registeredSenderKeys = (state: TeamState, id: string): Keyset | undefined => {
  try {
    return select.device(state, id).keys
  } catch {
    try {
      return select.server(state, id).identityKeys
    } catch {
      return undefined
    }
  }
}

const acceptanceSender = (sender: AcceptanceSender): { id: string; signatureSecretKey: Base58 } =>
  'serverId' in sender
    ? { id: sender.serverId, signatureSecretKey: sender.identityKeys.signature.secretKey }
    : { id: sender.deviceId, signatureSecretKey: sender.keys.signature.secretKey }

const ACCEPT_INVITATION_PAYLOAD_KEYS = [
  'encryptedAcceptance',
  'senderDeviceId',
  'signature',
  'version',
] as const

const INVITATION_ACCEPTANCE_KEYS = [
  'acceptorDeviceId',
  'claimDigest',
  'domain',
  'identityNonce',
  'invitationId',
  'invitationKind',
  'inviteeNonce',
  'serializedGraph',
  'teamKeyring',
  'version',
] as const

/** True only for the exact outer payload understood by this protocol version. */
export const isAcceptInvitationPayload = (value: unknown): value is AcceptInvitationPayload => {
  try {
    assertAcceptInvitationPayload(value)
    return true
  } catch {
    return false
  }
}

function assertAcceptInvitationPayload(value: unknown): asserts value is AcceptInvitationPayload {
  assertExactKeys(value, ACCEPT_INVITATION_PAYLOAD_KEYS)
  protocolAssert(
    value.version === INVITATION_ACCEPTANCE_VERSION,
    'Unsupported invitation acceptance'
  )
  protocolAssert(
    typeof value.senderDeviceId === 'string',
    'Invalid invitation acceptance sender ID'
  )
  protocolAssert(
    typeof value.signature === 'string' && base58.detect(value.signature),
    'Invalid invitation acceptance signature'
  )
  protocolAssert(
    value.encryptedAcceptance instanceof Uint8Array,
    'Invalid encrypted invitation acceptance'
  )
}

function assertInvitationAcceptance(value: unknown): asserts value is InvitationAcceptanceEnvelope {
  assertExactKeys(value, INVITATION_ACCEPTANCE_KEYS)
  protocolAssert(
    value.domain === INVITATION_ACCEPTANCE_DOMAIN,
    'Invalid invitation acceptance domain'
  )
  protocolAssert(
    value.version === INVITATION_ACCEPTANCE_VERSION,
    'Unsupported invitation acceptance'
  )
  protocolAssert(
    typeof value.invitationId === 'string' && base58.detect(value.invitationId),
    'Invalid invitation acceptance ID'
  )
  protocolAssert(
    value.invitationKind === 'member' || value.invitationKind === 'device',
    'Invalid invitation acceptance kind'
  )
  protocolAssert(
    typeof value.claimDigest === 'string' && base58.detect(value.claimDigest),
    'Invalid invitation acceptance claim digest'
  )
  protocolAssert(
    typeof value.identityNonce === 'string' && base58.detect(value.identityNonce),
    'Invalid invitation acceptance identity nonce'
  )
  protocolAssert(
    typeof value.inviteeNonce === 'string' && base58.detect(value.inviteeNonce),
    'Invalid invitation acceptance invitee nonce'
  )
  protocolAssert(
    typeof value.acceptorDeviceId === 'string',
    'Invalid invitation acceptance acceptor device ID'
  )
  protocolAssert(value.serializedGraph instanceof Uint8Array, 'Invalid invitation acceptance graph')
  protocolAssert(isRecord(value.teamKeyring), 'Invalid invitation acceptance keyring')
}

function assertExactKeys<Keys extends readonly string[]>(
  value: unknown,
  expectedKeys: Keys
): asserts value is Record<Keys[number], unknown> {
  protocolAssert(isRecord(value), 'Invitation acceptance must be an object')
  const actualKeys = Object.keys(value).sort((a, b) => a.localeCompare(b))
  const expected = [...expectedKeys].sort((a, b) => a.localeCompare(b))
  protocolAssert(
    actualKeys.length === expected.length &&
      actualKeys.every((key, index) => key === expected[index]),
    'Invitation acceptance has unexpected fields'
  )
}

/** Schema/version errors are distinct from authentication or transcript failures. */
export class InvitationAcceptanceProtocolError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'InvitationAcceptanceProtocolError'
  }
}

const protocolAssert: (condition: unknown, message: string) => asserts condition = (
  condition,
  message
) => {
  if (!condition) throw new InvitationAcceptanceProtocolError(message)
}

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value)
