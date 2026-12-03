import { EventEmitter } from '@herbcaudill/eventemitter42'
import type {
  Hash,
  KeyMetadata,
  KeyScope,
  Keyring,
  Keyset,
  KeysetWithSecrets,
  Payload,
  Signer,
  Store,
  UnixTimestamp,
  UserWithSecrets,
} from '@localfirst/crdx'
import {
  createKeyset,
  createStore,
  getChildMap,
  getLatestGeneration,
  isKeyset,
  keyId,
  redactKeys,
} from '@localfirst/crdx'
import { randomKey, signatures, symmetric, type Base64, TEAM_MESSAGE } from '@localfirst/crypto'
import { assert, Logger } from '@localfirst/shared'
import * as identity from 'connection/identity.js'
import { type Challenge } from 'connection/types.js'
import * as devices from 'device/index.js'
import { type Device } from 'device/index.js'
import * as invitations from 'invitation/index.js'
import { type InvitationClaim, type ProofOfInvitation } from 'invitation/index.js'
import { normalize } from 'invitation/normalize.js'
import * as lockbox from 'lockbox/index.js'
import { CheckedKeyStore } from '../lockbox/CheckedKeyStore.js'
import { type AddRoleInput, ADMIN, type Role } from 'role/index.js'
import { castServer } from 'server/castServer.js'
import { type Host, type Server } from 'server/types.js'
import { type LocalContext } from 'team/context.js'
import { KeyType, scopesMatch } from 'util/index.js'
import { ADMIN_SCOPE, ALL, TEAM_SCOPE, initialState } from './constants.js'
import { decryptTeamGraph } from './decryptTeamGraph.js'
import { isDisabledAction } from './disabledActions.js'
import { membershipResolver as resolver } from './membershipResolver.js'
import { redactUser } from './redactUser.js'
import { reducer } from './reducer.js'
import * as select from './selectors/index.js'
import { maybeDeserialize, serializeTeamGraph } from './serialize.js'
import { deviceSigner } from './signer.js'
import type {
  DeviceRecord,
  EncryptedEnvelope,
  EncryptStreamTeamPayload,
  InvitationMap,
  InviteResult,
  Member,
  NewMember,
  ServerRecord,
  SignedEnvelope,
  TeamAction,
  TeamGraph,
  TeamOptions,
  TeamState,
} from './types.js'
import { isNewTeam } from './types.js'
import { canUserAddMemberToRole } from './validate.js'
import { isAdminOnlyActionType } from './isAdminOnlyAction.js'

const { DEVICE, SERVER, SERVER_IDENTITY, USER } = KeyType
/**
 * The `Team` class wraps a `TeamGraph` and exposes methods for adding and removing
 * members, assigning roles, creating and using invitations, and encrypting messages for
 * individuals, for the team, or for members of specific roles.
 */
export class Team extends EventEmitter<TeamEvents> {
  public state: TeamState = initialState

  private readonly store: Store<TeamState, TeamAction>
  private readonly context: LocalContext
  private readonly seed: string
  private readonly logger: Logger

  /** The identity this instance signs links with: our device, or — on a server — the server itself. */
  private readonly signer: Signer

  /** Our member identity. On a server this is the server's projection as a member. */
  private readonly user: UserWithSecrets

  /** The keys that open lockboxes addressed to us: our device keys, or a server's rotatable keys. */
  private lockboxKeys: KeysetWithSecrets
  #checkedKeys = new CheckedKeyStore()

  /**
   * We can make a team instance either by creating a brand-new team, or restoring one from a stored graph.
   */
  constructor(options: TeamOptions) {
    super()

    // ignore coverage
    this.seed = options.seed ?? randomKey()
    this.context = options.context

    if ('user' in options.context) {
      const { user, device } = options.context
      this.user = user
      this.lockboxKeys = this.#checkedKeys.pin(device.keys)
      // Members author links as their device: device keys never rotate, so a signature stays
      // checkable against the device's registration forever.
      this.signer = deviceSigner(device)
    } else {
      const { server } = options.context
      this.user = castServer.toUser(server)
      this.lockboxKeys = this.#checkedKeys.pin(server.keys)
      // A server signs with its identity keys, which are separate from the rotatable keys its
      // lockboxes are addressed to.
      this.signer = castServer.toSigner(server)
    }

    const moduleName = `auth:team:${this.userName}`
    this.logger = new Logger({
      moduleName,
      sharedLogger: options.sharedLogger,
      extendSharedLogger: true,
    })
    this.logger.debug('loading team')

    // Initialize a CRDX store for the team
    if (isNewTeam(options)) {
      this.logger.debug('creating new team', options.teamName)
      // Create a new team with the current user as founding member

      assert('user' in this.context, `Servers can't create teams`)
      const { user, device } = this.context

      // Team & role secrets are never stored in plaintext, only encrypted into individual
      // lockboxes. Here we generate new keysets for the team and for the admin role, and store
      // these in new lockboxes for the founding member
      const lockboxTeamKeysForMember = lockbox.create(options.teamKeys, user.keys)
      const adminKeys = createKeyset(ADMIN_SCOPE, this.seed)
      const lockboxAdminKeysForMember = lockbox.create(adminKeys, user.keys)

      // We also store the founding user's keys in a lockbox for the user's device
      const lockboxUserKeysForDevice = lockbox.create(user.keys, device.keys)

      // We're creating a new graph; this information is to be recorded in the root link. The
      // metadata rides along in the root rather than in a follow-up link, so that a team is exactly
      // one link old when it's created and there's no window in which it has no metadata.
      const rootPayload = {
        name: options.teamName,
        rootMember: redactUser(user),
        rootDevice: devices.redactDevice(device),
        metadata: options.metadata ?? { selfAssignableRoles: [] },
        lockboxes: [lockboxTeamKeysForMember, lockboxAdminKeysForMember, lockboxUserKeysForDevice],
      }

      // Create CRDX store
      this.store = createStore({
        signer: this.signer,
        reducer,
        resolver,
        initialState,
        rootPayload,
        keys: options.teamKeys,
        logger: this.logger,
      })
    } else {
      this.logger.debug('loading existing team')
      // Rehydrate a team from an existing graph
      // Create CRDX store
      this.store = createStore({
        signer: this.signer,
        reducer,
        resolver,
        initialState,
        graph: maybeDeserialize(options.source, options.teamKeyring),
        keys: options.teamKeyring,
        logger: this.logger,
      })
    }

    this.state = this.store.getState()
    this.logger = this.logger.extend(this.id)
    this.logger.debug('team loaded')

    // Wire up event listeners
    this.on('updated', () => {
      // If we're admin, check for pending key rotations
      this.checkForPendingKeyRotations()
    })
  }

  /** ************** PUBLIC API */

  public get graph() {
    return this.store.getGraph() as TeamGraph
  }

  /** We use the hash of the graph's root as a unique ID for the team. */
  public get id() {
    return this.graph.root as Base64
  }

  /** Returns this team's user-facing name. */
  public get teamName() {
    return this.state.teamName
  }

  public setTeamName(teamName: string) {
    this.dispatch({ type: 'SET_TEAM_NAME', payload: { teamName } })
  }

  /** ************** CONTEXT */

  public get userName() {
    return this.user.userId
  }

  public get userId() {
    return this.user.userId
  }

  private get isServer() {
    return 'server' in this.context
  }

  /** ************** TEAM STATE
   *
   * All the logic for *reading* team state is in selectors (see `/team/selectors`).
   *
   * Most of the logic for *modifying* team state is in transforms (see `/team/transforms`), which
   * are executed by the reducer. To mutate team state, we dispatch changes to the graph, and then
   * run the graph through the reducer to recalculate team state.
   *
   * Any crypto operations involving the current user's secrets (for example, opening or creating
   * lockboxes, or signing links) are done here, not in the selectors or in the reducer. Only the
   * public-facing outputs (for example, the resulting lockboxesInScope, or the signed links) are
   * posted on the graph.
   */

  public save = () => serializeTeamGraph(this.graph)

  /**
   * Merges another graph (e.g. from a peer) with ours.
   * @returns This `Team` instance.
   */
  public merge = (theirGraph: TeamGraph) => {
    // A graph from a peer arrives with plaintext links attached; those are theirs to write, so we
    // reconstruct every body from the ciphertext its hash commits to before merging.
    try {
      const authenticatedGraph = decryptTeamGraph({
        encryptedGraph: { ...theirGraph, childMap: getChildMap(theirGraph) },
        teamKeys: this.teamKeyring(),
        deviceKeys: this.lockboxKeys,
        checkedKeys: this.#checkedKeys,
        extendableLogger: this.logger,
      })
      this.store.merge(authenticatedGraph)
    } catch (error) {
      // Decryption can open deliveries before the whole graph is accepted. Drop speculative
      // records on failure so rejected branches cannot accumulate material for the Team's lifetime.
      this.#checkedKeys = new CheckedKeyStore()
      // Keep our own lockbox keys an owned record so later key use does not recheck them.
      this.lockboxKeys = this.#checkedKeys.pin(this.lockboxKeys)
      throw error
    }
    this.state = this.store.getState()

    this.emit('updated', { head: this.graph.head })
    return this
  }

  /** Add a link to the graph, then recompute team state from the new graph */
  public dispatch(action: TeamAction, teamKeys: KeysetWithSecrets = this.teamKeys()) {
    this.assertEnabled(action.type)
    this.store.dispatch(action, teamKeys)
    this.state = this.store.getState()
    this.emit('updated', { head: this.graph.head })
  }

  /** ************** MEMBERS */

  /** Returns true if the team has a member with the given userId */
  public has = (userId: string) => select.hasMember(this.state, userId)

  /** Returns all members, or the members with the supplied ids. */
  public members(userIds?: string[], options?: LookupOptions): Member[]
  /** Returns the member with the given user name */
  public members(userId: string, options?: LookupOptions): Member // Overload: one member
  //
  public members(
    userIdOrIds: string | string[] = ALL,
    options = { includeRemoved: true, throwOnMissing: true }
  ): Member | Member[] {
    if (typeof userIdOrIds === 'string') {
      return userIdOrIds === ALL //
        ? this.state.members // All members
        : select.member(this.state, userIdOrIds, options) // One member
    }

    return select.members(this.state, userIdOrIds, options) // Many members
  }

  /**
   * Adds a member to the team, along with the device they'll use. Since this method assumes that
   * you know the member's secret keys, it only makes sense for unit tests. In real-world scenarios,
   * you'll need to use the `team.invite` workflow to add members without relying on some kind of
   * public key infrastructure.
   *
   * A member and their first device are registered together, in one link. There's no way to
   * register a device for an existing member here — that goes through a device invitation, so that
   * the device proves it holds its own keys.
   */
  public addForTesting = (user: UserWithSecrets, roles: string[] = [], device?: Device) => {
    if (this.has(user.userId)) return

    const member = { ...redactUser(user), roles, devices: device ? [device] : undefined }

    // Make lockboxes for the new member, and for their device to get at the member's keys
    const lockboxes = this.createMemberLockboxes(member)
    if (device) lockboxes.push(lockbox.create(user.keys, device.keys))

    // Post the member to the graph
    this.dispatch({
      type: 'ADD_MEMBER',
      payload: { member, roles, lockboxes },
    })
  }

  /** Member removal is disabled in protocol 4. */
  public remove = (userId: string) => {
    this.assertEnabled('REMOVE_MEMBER')

    // Create new keys & lockboxes for any keys this person had access to
    const lockboxes = this.rotateKeys({ type: USER, name: userId }, { excludeMemberId: userId })

    // Post the removal to the graph
    this.dispatch({
      type: 'REMOVE_MEMBER',
      payload: {
        userId,
        lockboxes,
      },
    })
  }

  /** Returns true if the member was once on the team but was removed */
  public memberWasRemoved = (userId: string) => select.memberWasRemoved(this.state, userId)

  /** ************** ROLES */

  /** Returns all roles in the team */
  public roles(): Role[]
  /** Returns the role with the given name */
  public roles(roleName: string): Role
  //
  public roles(roleName: string = ALL): Role | Role[] {
    return roleName === ALL //
      ? this.state.roles // All roles
      : select.role(this.state, roleName) // One role
  }

  /** Returns true if the member with the given userId has the given role */
  public memberHasRole = (userId: string, roleName: string) =>
    select.memberHasRole(this.state, userId, roleName)

  /** Returns true if the member with the given userId is a member of the 3 role */
  public memberIsAdmin = (userId: string) => select.memberIsAdmin(this.state, userId)

  /** Returns true if the team has a role with the given name */
  public hasRole = (roleName: string) => select.hasRole(this.state, roleName)

  /** Returns a list of members who have the given role */
  public membersInRole = (roleName: string): Member[] => select.membersInRole(this.state, roleName)

  /** Returns a list of members who are in the admin role */
  public admins = (): Member[] => select.admins(this.state)

  /** Add a role to the team */
  public addRole = (input: AddRoleInput | string) => {
    let role: Role
    if (typeof input === 'string') {
      role = { roleName: input, createdBy: this.userId }
    } else {
      role = {
        ...input,
        createdBy: this.userId,
      }
    }

    // We're creating this role so we need to generate new keys
    const roleKeys = createKeyset({ type: KeyType.ROLE, name: role.roleName }, this.seed)

    // Administrator access is an explicit part of the role-key policy. A role is delivered to the
    // current ADMIN key; members gain that key only through an authorized ADMIN membership grant.
    const lockboxes = this.memberIsAdmin(this.userId)
      ? [lockbox.create(roleKeys, this.adminKeys())]
      : []

    // Post the role to the graph. Creating a role does NOT make the creator a member of it: an
    // admin can already open the role's keys through the explicit administrator access rule above,
    // and adding oneself as a member is a separate, explicit act (addMemberRole). #26's own
    // roles.test.ts asserts exactly
    // this ("adds a role" expects the role to have only the members later assigned to it; "admins
    // have access to all role keys" expects the admin NOT to be a member) — the auto-membership its
    // addRole grew fails those tests on pristine auth main, and it also breaks A's on-admission
    // `member`-role grant (the founder would already hold `member`, turning the grant into a
    // rejected self-assignment that kills the connection). Aligning with #26's tests + A's design.
    this.dispatch({
      type: 'ADD_ROLE',
      payload: { ...role, lockboxes },
    })
  }

  /** Graph role removal is disabled in protocol 4. Quiet channel deletion uses OrbitDB metadata. */
  public removeRole = (roleName: string) => {
    this._isRoleRemovable(roleName, true)

    this.dispatch({
      type: 'REMOVE_ROLE',
      payload: { roleName },
    })
  }

  private readonly _isRoleRemovable = (roleName: string, assertOnFalse: boolean): boolean => {
    const anyRoleButAdmin = roleName !== ADMIN
    if (assertOnFalse) {
      assert(anyRoleButAdmin, 'Cannot remove admin role')
    }

    return anyRoleButAdmin
  }

  /** Dispatch the add role action */
  private _dispatchAddMemberRole(userId: string, roleName: string, lockboxes: lockbox.Lockbox[]) {
    this.dispatch({
      type: 'ADD_MEMBER_ROLE',
      payload: { userId, roleName, lockboxes },
    })
  }

  /** Give a member a role */
  public addMemberRole = (userId: string, roleName: string, decryptionKeys?: KeysetWithSecrets) => {
    // Make a lockbox for the role
    const member = this.members(userId)
    const allGenKeys = this.roleKeysAllGenerations(roleName, decryptionKeys)
    const lockboxRoleKeysForMember = allGenKeys.map(roleKeys =>
      lockbox.create(roleKeys, member.keys)
    )

    // Post the member role to the graph
    this._dispatchAddMemberRole(userId, roleName, lockboxRoleKeysForMember)
  }

  /**
   * Give yourself a self-assignable role using role keys received out of band.
   *
   * `createLockbox` no longer publishes the delivery to the graph, so this accepts the opened
   * role keyset(s), not the recipient keyset that originally decrypted their lockboxes.
   */
  public addMemberRoleToSelf = (
    roleName: string,
    roleKeys: KeysetWithSecrets | KeysetWithSecrets[]
  ) => {
    assert(
      this.state.metadata.selfAssignableRoles.includes(roleName),
      `Cannot self-assign role ${roleName}`
    )
    const keysets = Array.isArray(roleKeys) ? roleKeys : [roleKeys]
    assert(
      keysets.length > 0 &&
        keysets.every(keys => keys.type === KeyType.ROLE && keys.name === roleName),
      `Expected ${roleName} role keys`
    )
    const member = this.members(this.userId)
    this._dispatchAddMemberRole(
      this.userId,
      roleName,
      keysets.map(keys => lockbox.create(keys, member.keys))
    )
  }

  /** Removing a member from a role is disabled in protocol 4. */
  public removeMemberRole = (userId: string, roleName: string) => {
    this.assertEnabled('REMOVE_MEMBER_ROLE')
    if (roleName === ADMIN) {
      const adminCount = this.membersInRole(ADMIN).length
      assert(adminCount > 1, "Can't remove the last admin")
    }

    // Create new keys & lockboxes for any keys this person had access to via this role
    const lockboxes = this.rotateKeys(
      { type: KeyType.ROLE, name: roleName },
      { excludeRoleMember: { userId, roleName } }
    )

    // Post the removal to the graph
    this.dispatch({
      type: 'REMOVE_MEMBER_ROLE',
      payload: { userId, roleName, lockboxes },
    })
  }

  /** Check if member is priveleged enough to perform a specific action */
  private _memberHasPrivelegeToPerformAction(
    memberId: string,
    actionType: TeamAction['type']
  ): boolean {
    if (!isAdminOnlyActionType(actionType)) {
      return true
    }
    return this.memberIsAdmin(memberId)
  }

  /** Check if member has permissions to add members to a role */
  public memberCanAddMembersToRole(roleName: string, memberId: string): boolean {
    if (!this._memberHasPrivelegeToPerformAction(memberId, 'ADD_MEMBER_ROLE')) {
      return false
    }
    if (!this.memberHasRole(memberId, roleName)) {
      return false
    }
    // This predicate answers whether `memberId` may add other members. Self-assignment has its own
    // explicit API and validation path.
    return canUserAddMemberToRole(roleName, memberId, undefined, this.state)
  }

  /** Role membership removal is unavailable in protocol 4, including for administrators. */
  public memberCanRemoveMembersFromRole(roleName: string, memberId: string): boolean {
    if (isDisabledAction({ type: 'REMOVE_MEMBER_ROLE' })) return false
    if (!this._memberHasPrivelegeToPerformAction(memberId, 'REMOVE_MEMBER_ROLE')) {
      return false
    }
    return this.memberHasRole(memberId, roleName)
  }

  /** Check if member has permissions to create roles */
  public memberCanCreateRole(memberId: string): boolean {
    return this._memberHasPrivelegeToPerformAction(memberId, 'ADD_ROLE')
  }

  /** Authorization for Quiet's channel metadata deletion; does not enable graph REMOVE_ROLE. */
  public memberCanDeleteRole(roleName: string, memberId: string): boolean {
    if (!this._memberHasPrivelegeToPerformAction(memberId, 'REMOVE_ROLE')) {
      return false
    }
    if (!this.memberHasRole(memberId, roleName)) {
      return false
    }
    return this._isRoleRemovable(roleName, false)
  }

  /** ************** DEVICES */

  /** Returns true if the team has a device with this id */
  public hasDevice = (deviceId: string, options?: LookupOptions): boolean =>
    select.hasDevice(this.state, deviceId, options)

  /** Finds a device by its id. Throws if we don't have exactly one. */
  public device(deviceId: string, options?: LookupOptions): DeviceRecord {
    return select.device(this.state, deviceId, options)
  }

  /** Device removal is disabled in protocol 4. */
  public removeDevice = (deviceId: string) => {
    this.assertEnabled('REMOVE_DEVICE')
    if (!this.hasDevice(deviceId)) throw new Error(`Device ${deviceId} not found`)

    // Create new keys & lockboxes for any keys this device had access to
    const lockboxes = this.rotateKeys(
      { type: DEVICE, name: deviceId },
      { excludeDeviceId: deviceId }
    )

    // Post the removal to the graph
    this.dispatch({
      type: 'REMOVE_DEVICE',
      payload: {
        deviceId,
        lockboxes,
      },
    })
  }

  /** Returns true if the device was once on the team but was removed */
  public deviceWasRemoved = (deviceId: string) => {
    return select.deviceWasRemoved(this.state, deviceId)
  }

  /** Finds the member that owns this device. Throws if there isn't exactly one. */
  public memberByDeviceId = (deviceId: string, options?: LookupOptions) => {
    return select.memberByDeviceId(this.state, deviceId, options)
  }

  /**
   * Checks a peer's answer to an identity challenge against the keys we have registered for it.
   *
   * A peer authenticates as the signer it authors links with: a device with its device keys, or a
   * server with its immutable identity keys.
   */
  public verifyIdentityProof = (challenge: Challenge, proof: Base64) => {
    const { type, name: id } = challenge
    const keys =
      type === DEVICE
        ? this.device(id, { includeRemoved: true }).keys
        : type === SERVER_IDENTITY
          ? this.servers(id, { includeRemoved: true }).identityKeys
          : undefined
    assert(keys, `Can't verify an identity claim of type ${type}`)

    return identity.verify(challenge, proof, keys).isValid
  }

  /** ************** INVITATIONS */

  /**
   * To invite a new member:
   *
   * Alice generates an invitation using a secret seed. The seed an be randomly generated, or
   * selected by Alice. Alice sends the invitation to Bob using a trusted channel.
   *
   * Meanwhile, Alice adds Bob to the graph as a new member, with appropriate roles (if
   * any) and any corresponding lockboxes.
   *
   * Bob can't authenticate directly as that member, since it has random temporary keys created by
   * Alice. Instead, Bob generates a proof of invitation, and when they try to connect to Alice or
   * Charlie they present that proof instead of authenticating.
   *
   * Once Alice or Charlie verifies Bob's proof, they send him the team graph. Bob uses that to
   * instantiate the team, then he updates the team with his real public keys and adds his current
   * device information.
   */
  public inviteMember({
    seed = invitations.randomSeed(),
    expiration,
    roleNames = [],
  }: {
    /** A secret to be passed to the invitee via a side channel. If not provided, one will be randomly generated. */
    seed?: string

    /** Time when the invitation expires. If not provided, the invitation does not expire. */
    expiration?: UnixTimestamp

    /** Existing self-assignable roles whose keys the invitation holder may claim after admission. */
    roleNames?: string[]
  } = {}): InviteResult {
    assert(!this.isServer, "Servers can't invite a member")

    // Normalize the seed (all lower case, strip spaces & punctuation)
    seed = normalize(seed)

    const uniqueRoleNames = [...new Set(roleNames)]
    for (const roleName of uniqueRoleNames) {
      assert(roleName !== ADMIN, 'The admin role cannot be granted through an invitation')
      assert(this.hasRole(roleName), `Cannot grant unknown role ${roleName} through an invitation`)
      assert(
        this.state.metadata.selfAssignableRoles.includes(roleName),
        `Cannot grant non-self-assignable role ${roleName} through an invitation`
      )
    }

    // Generate invitation
    const invitation = invitations.create({ seed, expiration, roleNames: uniqueRoleNames })
    const roleGrantKeys = invitations.generateRoleGrantKeys(seed)
    const lockboxes = uniqueRoleNames.flatMap(roleName =>
      this.roleKeysAllGenerations(roleName).map(keys => lockbox.create(keys, roleGrantKeys))
    )
    const { id } = invitation

    // Post invitation to graph
    this.dispatch({
      type: 'INVITE_MEMBER',
      payload: { invitation, lockboxes },
    })

    // Return the secret invitation seed (to pass on to invitee) and the invitation id (which could be used to revoke later)
    return { id, seed, teamId: this.id }
  }

  /**
   * Claims a self-assignable role whose existing keys were attached to a member invitation.
   *
   * Returns false for legacy invitations or invitations that did not declare this role. Once a
   * role is declared, an incomplete or stale delivery is rejected before membership is changed.
   */
  public addMemberRoleFromInvitation = (roleName: string, seed: string): boolean => {
    assert(!this.isServer, "Servers can't claim invitation role grants")
    seed = normalize(seed)

    const invitationId = invitations.deriveId(seed)
    const invitation = this.getInvitation(invitationId)
    if (invitation.kind !== 'member' || !invitation.roleNames?.includes(roleName)) return false
    assert(
      this.hasCurrentInvitationRoleGrant(invitationId, roleName),
      `Invitation role grant for ${roleName} is incomplete or stale`
    )

    const roleGrantKeys = invitations.generateRoleGrantKeys(seed)
    assert(
      invitation.roleGrantKeyId === keyId(roleGrantKeys),
      'Invitation role grant key does not match the invitation seed'
    )

    const openedRoleKeys = select
      .visibleKeys(this.state, roleGrantKeys, this.#checkedKeys)
      .filter(keys => keys.type === KeyType.ROLE && keys.name === roleName)
      .sort((a, b) => a.generation - b.generation)
    const currentGeneration = select.lockboxesInScope(this.state, {
      type: KeyType.ROLE,
      name: roleName,
    })[0]?.contents.generation

    assert(currentGeneration !== undefined, `Role ${roleName} has no established keys`)
    assert(
      openedRoleKeys.length === currentGeneration + 1 &&
        openedRoleKeys.every((keys, generation) => keys.generation === generation),
      `Invitation role grant for ${roleName} is incomplete or stale`
    )

    this.addMemberRoleToSelf(roleName, openedRoleKeys)
    return true
  }

  /**
   *  To invite an existing member's device:
   *
   *  On his laptop, Bob generates an invitation using a secret seed. He gets that seed to his phone
   *  using a QR code or by typing it in.
   *
   *  On his phone, Bob connects to his laptop (or to Alice or Charlie). Bob's phone presents its
   *  proof of invitation.
   *
   *  Once an existing device (Bob's laptop or Alice or Charlie) verifies Bob's phone's proof, they
   *  send it the team graph. Using the graph, the phone instantiates the team, then adds itself as
   *  a device.
   */
  public inviteDevice({
    seed = invitations.randomSeed(),
    expiration = (Date.now() + 30 * 60 * 1000) as UnixTimestamp,
  }: {
    /** A secret to be passed to the device via a side channel. If not provided, one will be randomly generated. */
    seed?: string

    /** Time when the invitation expires. Defaults to 30 minutes from now. */
    expiration?: UnixTimestamp
  } = {}): InviteResult {
    assert(!this.isServer, "Servers can't invite a device")

    seed = normalize(seed)

    // Generate invitation. Like every invitation it is multi-use (bounded by expiration): a
    // use-counter can't be enforced under concurrency, so a device invitation relies on its short
    // default expiration rather than a single-use guarantee.
    const invitation = invitations.create({ seed, expiration, userId: this.userId })

    // In order for the invited device to be able to access the user's keys, we put the user keys in
    // a lockbox that can be opened by an ephemeral keyset generated from the secret invitation
    // seed.
    const starterKeys = invitations.generateStarterKeys(seed)
    const lockboxUserKeysForDeviceStarterKeys = lockbox.create(this.user.keys, starterKeys)

    const { id } = invitation

    // Post invitation to graph
    this.dispatch({
      type: 'INVITE_DEVICE',
      payload: {
        invitation,
        lockboxes: [lockboxUserKeysForDeviceStarterKeys],
      },
    })

    // Return the secret invitation seed (to pass on to invitee) and the invitation id (which could be used to revoke later)
    return { id, seed, teamId: this.id }
  }

  /** Revoke an invitation. */
  public revokeInvitation = (id: string) => {
    // Mark the invitation as revoked
    this.dispatch({
      type: 'REVOKE_INVITATION',
      payload: { id },
    })
  }

  /** Returns true if the invitation has ever existed in this team (even if it's been used or revoked) */
  public hasInvitation(id: Base64): boolean {
    return select.hasInvitation(this.state, id)
  }

  /** Gets the invitation corresponding to the given id. If it does not exist, throws an error. */
  public getInvitation = (id: Base64) => select.getInvitation(this.state, id)

  /**
   * Checks an invitation role grant using only its public lockbox manifests.
   *
   * This lets a server reject a stale or incomplete grant before admitting an identity, without
   * learning the role keys. The invitee still authenticates and opens every ciphertext later.
   */
  public hasCurrentInvitationRoleGrant = (invitationId: Base64, roleName: string): boolean => {
    if (
      roleName === ADMIN ||
      !this.hasRole(roleName) ||
      !this.state.metadata.selfAssignableRoles.includes(roleName)
    ) {
      return false
    }
    if (!this.hasInvitation(invitationId)) return false
    const invitation = this.getInvitation(invitationId)
    if (
      invitation.kind !== 'member' ||
      !invitation.roleNames?.includes(roleName) ||
      invitation.roleGrantKeyId === undefined
    ) {
      return false
    }

    const currentGeneration = select.lockboxesInScope(this.state, {
      type: KeyType.ROLE,
      name: roleName,
    })[0]?.contents.generation
    if (currentGeneration === undefined) return false

    const deliveredGenerations = new Set(
      this.state.lockboxes
        .filter(
          ({ contents, recipient }) =>
            contents.type === KeyType.ROLE &&
            contents.name === roleName &&
            recipient.type === invitations.INVITATION_ROLE_GRANT_KEY_TYPE &&
            recipient.name === invitation.id &&
            recipient.generation === 0 &&
            recipient.keyId === invitation.roleGrantKeyId
        )
        .map(({ contents }) => contents.generation)
    )

    return (
      deliveredGenerations.size === currentGeneration + 1 &&
      Array.from({ length: currentGeneration + 1 }, (_, generation) => generation).every(
        generation => deliveredGenerations.has(generation)
      )
    )
  }

  /**
   * Check that the invitation is still usable, that the proof of invitation checks out against the
   * claimed identity, and that whoever is claiming it holds the device's keys.
   */
  public validateInvitation = (
    proof: ProofOfInvitation,
    claim: InvitationClaim,
    possessionProof: Base64
  ) => {
    const { id } = proof
    if (!this.hasInvitation(id)) return invitations.fail("This invitation code doesn't match.")

    const invitation = this.getInvitation(id)

    // Make sure the invitation hasn't already been used, hasn't expired, and hasn't been revoked
    const canBeUsedResult = invitations.invitationCanBeUsed(invitation, Date.now())
    if (!canBeUsedResult.isValid) return canBeUsedResult

    // Validate the proof of invitation against the claim it was signed over
    const proofValidation = invitations.validate(proof, invitation, claim)
    if (!proofValidation.isValid) return proofValidation

    // ...and that the device being registered actually holds its own keys. We know the seed, so we
    // could have produced the proof above ourselves; only the device can produce this one.
    return invitations.validatePossessionProof({ invitationId: id, claim, proof: possessionProof })
  }

  public invitations(): InvitationMap {
    return select.invitations(this.state)
  }

  /**
   * An existing team member (or a server) calls this to admit a new member and their first device,
   * based on the invitee's proof of invitation.
   *
   * We post the proof and the claim on the graph rather than a summary of them, so that every
   * other replica re-derives the admitted identity from the same signed material we did.
   */
  public admitMember = (
    proof: ProofOfInvitation,
    claim: invitations.MemberInvitationClaim,
    possessionProof: Base64
  ) => {
    const validation = this.validateInvitation(proof, claim, possessionProof)
    if (!validation.isValid) throw validation.error

    const { id } = proof

    // We know the team keys, so we can put them in a lockbox for the new member now (even if we're
    // not an admin). We lockbox *every* generation, not just the latest: links written before a key
    // rotation — the root, always — can only be opened with the generation they were written under,
    // and a member admitted after a rotation would otherwise have no way to reach those keys (the
    // admission already hands them the full keyring over the wire; this persists it on the graph so
    // `teamKeyring()` can rebuild it). This mirrors how role keys are lockboxed for a new role member.
    const lockboxTeamKeysForMember = this.keysAllGenerations(TEAM_SCOPE).map(keys =>
      lockbox.create(keys, claim.memberKeys)
    )

    // Post admission to the graph
    this.dispatch({
      type: 'ADMIT_MEMBER',
      payload: {
        id,
        proof,
        claim,
        possessionProof,
        lockboxes: lockboxTeamKeysForMember,
      },
    })
  }

  /** An existing team member calls this to admit a new device based on proof of invitation */
  public admitDevice = (
    proof: ProofOfInvitation,
    claim: invitations.DeviceInvitationClaim,
    possessionProof: Base64
  ) => {
    const validation = this.validateInvitation(proof, claim, possessionProof)
    if (!validation.isValid) throw validation.error

    // Post admission to the graph. The device's owner comes from the invitation record, which the
    // reducer reads for itself — nothing about the owner travels in this payload.
    this.dispatch({
      type: 'ADMIT_DEVICE',
      payload: {
        id: proof.id,
        proof,
        claim,
        possessionProof,
      },
    })
  }

  /**
   * Once a newly admitted member has received the graph and can instantiate the team, they call
   * this to store their user keys in a lockbox their device can open.
   *
   * Their device was registered by the admission itself, so this link is authored by a signer the
   * team already knows. (Before device-signed links, this is where the new device registered
   * itself — which is exactly the hole that let an unregistered device vouch for itself.)
   */
  public join = (teamKeyring: Keyring) => {
    assert('user' in this.context, "Can't join as member on server")
    const { user, device } = this.context
    this.logger.debug('joining pre-existing team')

    const teamKeys = getLatestGeneration(teamKeyring)
    const lockboxUserKeysForDevice = lockbox.create(user.keys, device.keys)

    this.dispatch(
      {
        type: 'PUBLISH_USER_KEYS_TO_DEVICE',
        payload: { deviceId: device.deviceId, lockboxes: [lockboxUserKeysForDevice] },
      },
      teamKeys
    )
  }

  /** ************** SERVERS */

  /**
   * A server is an always-on, always-connected device that is available to the team but does not
   * belong to any one member. For example, `automerge-repo` calls this a "sync server".
   *
   * A server has a host name that uniquely identifies it (e.g. `example.com`, `localhost:8080`, or
   * `188.26.221.135`).
   *
   * The expected usage is for the application to add a server or servers immediately after the team
   * is created. More servers can be added later; server removal is disabled in protocol 4.
   *
   * Just before adding a server, the application should send it the latest graph and the team keys
   * (so it can decrypt the team graph). No invitation or authentication is necessary in this phase,
   * as a TLS connection to a trusted address is sufficient to ensure the security of that
   * connection. In response, the server should send back its public keys. This library is not
   * involved in that process.
   *
   * The application should then add the server to the team using `addServer`, passing in the
   * server's public keys. At that point the server will be able to authenticate with other devices
   * using the same protocol as for members.
   *
   * The only actions that a server can dispatch to the graph are `ADMIT_MEMBER` and `ADMIT_DEVICE`.
   * The server needs to be able to admit invited members and devices in order to support
   * star-shaped networks where every device connects to a server, rather than directly to each
   * other.)
   */
  public addServer = (server: Server) => {
    const lockboxes = this.createMemberLockboxes(castServer.toMember(server))

    this.dispatch({
      type: 'ADD_SERVER',
      payload: { server, lockboxes },
    })
  }

  /** Server removal is disabled in protocol 4. */
  public removeServer = (serverId: string) => {
    this.assertEnabled('REMOVE_SERVER')
    const lockboxes = this.rotateKeys(
      { type: SERVER, name: serverId },
      { excludeServerId: serverId }
    )

    this.dispatch({
      type: 'REMOVE_SERVER',
      payload: { serverId, lockboxes },
    })
  }

  /** Returns a list of all servers on the team. */
  public servers(): ServerRecord[] // Overload: all servers
  /** Returns the server with the given serverId */
  public servers(serverId: string, options?: { includeRemoved: boolean }): ServerRecord // Overload: one server
  //
  public servers(
    serverId: string = ALL, //
    options = { includeRemoved: true }
  ) {
    return serverId === ALL //
      ? this.state.servers // All servers
      : select.server(this.state, serverId, options) // One server
  }

  /**
   * Returns every server registered under the given host.
   *
   * For display and routing only. A host is a label a server can change, and nothing stops two
   * servers from claiming the same one, so it can't identify anything — hence a list rather than a
   * single result.
   */
  public serversByHost = (host: Host, options = { includeRemoved: false }) =>
    select.serversByHost(this.state, host, options)

  /** Returns true if the server was once on the team but was removed */
  public serverWasRemoved = (serverId: string) => select.serverWasRemoved(this.state, serverId)

  public hasServer = (serverId: string, options = { includeRemoved: false }) =>
    select.hasServer(this.state, serverId, options)

  /** ************** MESSAGES */

  public addMessage = (message: unknown) => {
    this.dispatch({
      type: 'MESSAGE',
      payload: { message },
    })
  }

  public messages = <T = unknown>() => select.messages(this.state) as T[]

  /** ************** CRYPTO */

  /**
   * Symmetrically encrypt a payload for the given scope using keys available to the current user.
   *
   * > *Note*: Since this convenience function uses symmetric encryption, we can only use it to
   * encrypt for scopes the current user has keys for (e.g. the whole team, or roles they belong
   * to). If we need to encrypt asymmetrically, we use the functions in the crypto module directly.
   */
  public encrypt = (payload: Payload, roleName?: string): EncryptedEnvelope => {
    const scope = roleName ? { type: KeyType.ROLE, name: roleName } : TEAM_SCOPE
    const { secretKey, generation } = this.keys(scope)
    return {
      contents: symmetric.encryptBytes(payload, secretKey),
      recipient: { ...scope, generation },
    }
  }

  /** Decrypt a payload using keys available to the current user. */
  public decrypt = (message: EncryptedEnvelope): Payload => {
    const { secretKey } = this.keys(message.recipient)
    return symmetric.decryptBytes(message.contents, secretKey)
  }

  /**
   * Symmetrically encrypt a byte stream for the given scope using keys available to the current user.
   *
   * > *Note*: Since this convenience function uses symmetric encryption, we can only use it to
   * encrypt for scopes the current user has keys for (e.g. the whole team, or roles they belong
   * to). If we need to encrypt asymmetrically, we use the functions in the crypto module directly.
   */
  public encryptStream = (
    stream: AsyncIterable<Uint8Array>,
    roleName?: string
  ): EncryptStreamTeamPayload => {
    const scope = roleName ? { type: KeyType.ROLE, name: roleName } : TEAM_SCOPE
    const { secretKey, generation } = this.keys(scope)

    const { header, encryptStream } = symmetric.encryptBytesStream(stream, secretKey)
    return {
      header,
      encryptStream,
      recipient: { ...scope, generation },
    }
  }

  /** Decrypt a byte stream using keys available to the current user and a header generated during encryption. */
  public decryptStream = (
    encryptedStream: AsyncIterable<Uint8Array>,
    header: Uint8Array,
    recipient: KeyMetadata
  ): AsyncGenerator<any> => {
    const { secretKey } = this.keys(recipient)
    return symmetric.decryptBytesStream(encryptedStream, header, secretKey)
  }

  /** Sign a message using the current user's keys. */
  public sign = (contents: Payload): SignedEnvelope => {
    const {
      keys: {
        type,
        name,
        generation,
        signature: { secretKey },
      },
    } = this.user

    return {
      contents,
      signature: signatures.sign(contents, secretKey, TEAM_MESSAGE),
      author: { type, name, generation },
    }
  }

  /** Verify a signed message against the author's public key */
  public verify = (message: SignedEnvelope): boolean =>
    signatures.verify({
      payload: message.contents,
      signature: message.signature,
      publicKey: this.members(message.author.name).keys.signature,
      context: TEAM_MESSAGE,
    })

  /** ************** KEYS
   *
   * These methods all return keysets *with secrets* that are available to the local user. To get
   * other members' public keys, look up the member - the `keys` property contains their public keys.
   */

  /**
   * Returns the secret keyset (if available to the current device) for the given type and name. To
   * get other members' public keys, look up the member - the `keys` property contains their public
   * keys.
   */
  public keys = (
    scope: KeyMetadata | KeyScope,
    decryptionKeys: KeysetWithSecrets = this.lockboxKeys
  ) => select.keys(this.state, decryptionKeys, scope, this.#checkedKeys)

  public keysAllGenerations = (
    scope: KeyMetadata | KeyScope,
    decryptionKeys: KeysetWithSecrets = this.lockboxKeys
  ) => select.keysAllGen(this.state, decryptionKeys, scope, this.#checkedKeys)

  public allKeys = (decryptionKeys: KeysetWithSecrets = this.lockboxKeys) =>
    select.allKeys(this.state, decryptionKeys, this.#checkedKeys)

  /** Returns the keys for the given role. */
  public roleKeys = (roleName: string, generation?: number, decryptionKeys?: KeysetWithSecrets) =>
    this.keys({ type: KeyType.ROLE, name: roleName, generation }, decryptionKeys)

  /** Returns the keys for the given role. */
  public roleKeysAllGenerations = (roleName: string, decryptionKeys?: KeysetWithSecrets) =>
    this.keysAllGenerations({ type: KeyType.ROLE, name: roleName }, decryptionKeys)

  /** Returns the current team keys or a specific generation of team keys */
  public teamKeys = (generation?: number) => this.keys({ ...TEAM_SCOPE, generation })

  /**
   * Every generation of team keys we can get to. Lockboxes are the authoritative source, but the
   * store also retains generations it was handed or learned while decrypting — after a rotation
   * that reached us by sync, that can be a generation whose lockbox we haven't reduced yet. Losing
   * it means being unable to open links we hold the key for, so take the union.
   */
  public teamKeyring = () => ({
    ...this.store.getKeyring(),
    ...select.teamKeyring(this.state, this.lockboxKeys, this.#checkedKeys),
  })

  /** Returns the admin keyset. */
  public adminKeys = (generation?: number) => this.roleKeys(ADMIN, generation)

  /**
   * Member and server key replacement is disabled in protocol 4.
   *
   * Only these two kinds of keys rotate. Device keys and a server's identity keys are what their
   * ids are fingerprints of, and what their past links were signed with — rotating them would
   * break every signature they've ever made.
   */
  public changeKeys = (newKeys: KeysetWithSecrets) => {
    const { type, name } = newKeys
    assert(
      type === USER || type === SERVER,
      `Only ${USER} and ${SERVER} keys can be rotated (not ${type})`
    )

    const isForServer = type === SERVER
    const actionType = isForServer ? 'CHANGE_SERVER_KEYS' : 'CHANGE_MEMBER_KEYS'
    // Refuse before mutating the supplied keyset, which may alias the caller's current keys.
    assert(
      !isDisabledAction({ type: actionType }),
      `Removal and key rotation are disabled: ${actionType}`
    )
    const currentKeys = isForServer ? this.servers(name).keys : this.members(name).keys
    newKeys.generation = currentKeys.generation + 1

    // Treat the old keys as compromised, and generate new lockboxes for any keys they could see
    const lockboxes = this.rotateKeys(newKeys)

    // Post the new public keys to the graph
    this.dispatch({
      type: actionType,
      payload: { keys: redactKeys(newKeys), lockboxes },
    })

    // If those were our own keys, start using the new ones
    if (name === this.userId) {
      this.user.keys = newKeys
      // A server's rotatable keys are also the keys its lockboxes are addressed to
      if (isForServer) this.lockboxKeys = this.#checkedKeys.pin(newKeys)
    }
  }

  /**
   * Create lockboxes containing every available generation of a role's keys encrypted to an
   * arbitrary keyset.
   *
   * This is intentionally an out-of-band encryption utility. Publishing one of these boxes no
   * longer mutates the team graph or grants the recipient access through an ambient action.
   *
   * @param roleName Role whose keys we want to encapsulate in the lockbox (must be a role the user has!)
   * @param encryptionKeys Keys to encrypt the lockbox to
   * @returns Generated lockbox
   */
  public createLockbox = (
    roleName: string,
    encryptionKeys: KeysetWithSecrets
  ): lockbox.Lockbox[] => {
    const roleKeys = this.roleKeysAllGenerations(roleName)
    return roleKeys.map(keys => lockbox.create(keys, encryptionKeys))
  }

  /**
   * Refuses a disabled action. The removal producers call this before rotating keys, because
   * rotating can fail for reasons (such as not holding the admin keys) that would hide this one.
   */
  private assertEnabled(type: TeamAction['type']) {
    assert(!isDisabledAction({ type }), `Removal and key rotation are disabled: ${type}`)
  }

  private checkForPendingKeyRotations() {
    // Invalid admission cleanup can request rotations even without a REMOVE_* action. Do not
    // let an update callback dispatch a disabled action after a successful graph mutation.
    if (isDisabledAction({ type: 'ROTATE_KEYS' })) return
    // Only admins can rotate keys
    if (!this.memberIsAdmin(this.userId)) {
      return
    }

    for (const userId of this.state.pendingKeyRotations) {
      // We don't know if the user was added to any other roles, so we're just preemptively rotating
      // all lockboxes *we* can see (since we're an admin, we have access to all keys)
      const lockboxes = this.rotateKeys({
        type: USER,
        name: this.userId,
      })
      this.dispatch({ type: 'ROTATE_KEYS', payload: { userId, lockboxes } })
    }
  }

  private readonly createMemberLockboxes = (member: NewMember) => {
    // A newly registered recipient needs historical generations as well as the current key: old
    // graph links remain encrypted under the generation that existed when they were authored.
    const roleKeys = member.roles.flatMap((roleName: string) =>
      this.roleKeysAllGenerations(roleName)
    )
    const createLockboxRoleKeysForMember = (keys: KeysetWithSecrets) => {
      return lockbox.create(keys, member.keys)
    }
    return [...roleKeys, ...this.keysAllGenerations(TEAM_SCOPE)].map(createLockboxRoleKeysForMember)
  }

  /**
   * Given a compromised scope (e.g. a member or a role), find all scopes that are visible from that
   * scope, and generates new keys and lockboxes for each of those. Returns all of the new lockboxes
   * in a single array to be posted to the graph.
   *
   * You can pass it a scope, or a keyset (which includes the scope information). If you pass a
   * keyset, it will replace the existing keys with these.
   *
   * @param compromised If `compromised` is a keyset, that will become the new keyset for the
   * compromised scope. If it is just a scope, new keys will be randomly generated for that scope.
   */
  private readonly rotateKeys = (
    compromised: KeyScope | KeysetWithSecrets,
    {
      excludeMemberId,
      excludeDeviceId,
      excludeRoleMember,
      excludeServerId,
    }: {
      excludeMemberId?: string
      excludeDeviceId?: string
      excludeRoleMember?: { userId: string; roleName: string }
      excludeServerId?: string
    } = {}
  ) => {
    const newKeyset = isKeyset(compromised)
      ? compromised // We're given a keyset - use it as the new keys
      : createKeyset(compromised) // We're just given a scope - generate new keys for it

    // identify all the keys that are indirectly compromised
    const visibleScopes = select.visibleScopes(this.state, compromised)
    const otherNewKeysets = visibleScopes.map(scope => createKeyset(scope))

    // Generate new keys for each one
    const newKeysets = [newKeyset, ...otherNewKeysets]

    // The state defines who holds a shared key. Existing lockbox recipients only tell us which
    // scopes were exposed; they never decide who receives a replacement generation.
    const replaceRecipientKeys = (keys: Keyset) =>
      newKeysets.find(newKeyset => scopesMatch(newKeyset, keys)) ?? keys

    const activeMembers = this.state.members.filter(member => member.userId !== excludeMemberId)

    // Each role's keys are also delivered to the admin role. Lockboxes name keys only by key id, so
    // the admin role's public key is known only to those who hold it: only an admin can rotate.
    const currentAdminRecipient = () => {
      if (select.lockboxesInScope(this.state, { type: KeyType.ROLE, name: ADMIN }).length === 0) {
        return undefined
      }

      assert(this.memberIsAdmin(this.userId), 'Only an admin can rotate role keys')
      return this.adminKeys()
    }
    const recipientsForSharedScope = (scope: KeyScope) => {
      if (scope.type === KeyType.TEAM) {
        return [
          ...activeMembers.map(member => replaceRecipientKeys(member.keys)),
          ...this.state.servers
            .filter(server => server.serverId !== excludeServerId)
            .map(server => replaceRecipientKeys(server.keys)),
        ]
      }

      const roleMemberWasRemoved = (member: Member) =>
        excludeRoleMember !== undefined &&
        scope.name === excludeRoleMember.roleName &&
        member.userId === excludeRoleMember.userId
      const membersInRole = activeMembers.filter(
        member => member.roles.includes(scope.name) && !roleMemberWasRemoved(member)
      )
      const admins = activeMembers.filter(
        member => member.roles.includes(ADMIN) && !roleMemberWasRemoved(member)
      )
      if (scope.name === ADMIN) return admins.map(member => replaceRecipientKeys(member.keys))

      const nextAdminKeys = newKeysets.find(
        newKeyset => newKeyset.type === KeyType.ROLE && newKeyset.name === ADMIN
      )
      const adminRecipient = nextAdminKeys ?? currentAdminRecipient()
      return [
        ...membersInRole.map(member => replaceRecipientKeys(member.keys)),
        ...(adminRecipient === undefined ? [] : [adminRecipient]),
      ]
    }

    const newLockboxes = newKeysets.flatMap(newKeyset => {
      if (newKeyset.type === KeyType.TEAM || newKeyset.type === KeyType.ROLE) {
        const previous = select.lockboxesInScope(this.state, newKeyset)
        if (previous.length === 0) return []

        newKeyset.generation = previous[0].contents.generation + 1
        return recipientsForSharedScope(newKeyset).map(recipient =>
          lockbox.create(newKeyset, recipient)
        )
      }

      if (newKeyset.type !== USER || newKeyset.name === excludeMemberId) return []

      const member = this.state.members.find(candidate => candidate.userId === newKeyset.name)
      if (member === undefined) return []

      const priorGeneration = Math.max(
        member.keys.generation,
        ...select
          .lockboxesInScope(this.state, newKeyset)
          .map(lockbox => lockbox.contents.generation)
      )
      newKeyset.generation = Math.max(newKeyset.generation, priorGeneration + 1)
      const recipients = (member.devices ?? [])
        .filter(device => device.deviceId !== excludeDeviceId)
        .map(device => device.keys)
      return recipients.map(recipient => lockbox.create(newKeyset, recipient))
    })

    return newLockboxes
  }
}

type LookupOptions = {
  includeRemoved: boolean
}

type TeamEvents = {
  updated: (payload: { head: Hash[] }) => void
}
