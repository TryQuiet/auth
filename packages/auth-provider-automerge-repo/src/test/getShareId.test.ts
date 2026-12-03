import * as Auth from '@localfirst/auth'
import { base58, base64 } from '@localfirst/crypto'
import { getShareId } from 'getShareId.js'
import { describe, expect, it } from 'vitest'

const createTeam = (userName: string) => {
  const firstUseDevice = Auth.createFirstUseDevice({ deviceName: `${userName}'s laptop` })
  const userId = Auth.deriveUserId(firstUseDevice.deviceId)
  const user = Auth.createUser(userName, userId)
  return Auth.createTeam('team', { user, device: { ...firstUseDevice, userId } })
}

describe('getShareId', () => {
  // People type share ids as part of invitation codes, so they are base58 even though the team id
  // they come from is base64url
  it('is the first 12 base58 characters of the team id', () => {
    const team = createTeam('alice')
    const shareId = getShareId(team)

    expect(shareId).toHaveLength(12)
    expect(base58.detect(shareId)).toBe(true)
    expect(base64.detect(team.id)).toBe(true)
    expect(shareId).toBe(base58.encode(base64.decode(team.id)).slice(0, 12))
  })

  it('stays the same for a team and differs between teams', () => {
    const team = createTeam('alice')
    expect(getShareId(team)).toBe(getShareId(team))
    expect(getShareId(createTeam('bob'))).not.toBe(getShareId(team))
  })
})
