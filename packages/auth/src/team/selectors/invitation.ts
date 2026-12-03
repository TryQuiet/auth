import { type Base64 } from '@localfirst/crdx'
import { type TeamState } from 'team/types.js'
import { assert } from '@localfirst/shared'

export function hasInvitation(state: TeamState, id: Base64): boolean {
  return id in state.invitations
}

export function getInvitation(state: TeamState, id: Base64) {
  assert(hasInvitation(state, id), `No invitation with id '${id}' found.`)
  const invitation = state.invitations[id]
  return invitation
}

export function invitations(state: TeamState) {
  return state.invitations
}
