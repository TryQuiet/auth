import type { Team } from '@localfirst/auth'
import { base58, base64 } from '@localfirst/crypto'
import type { ShareId } from './types.js'

/**
 * We use the first few characters of the team ID, in base58, as the share ID. The team ID is a hash
 * of the team's root node, so it doesn't change. People type share IDs as part of invitation codes,
 * so they are base58, which leaves out characters that are easy to confuse.
 *
 * Truncating the team ID makes composite invitation keys (shareId + invitation seed) smaller and
 * thus more human-friendly. The tradeoff is the increased chance of collisions; 12 base58-encoded characters
 * give us 70 bits of entropy; according to [this calculator](https://kevingal.com/apps/collision.html),
 * you'd need to have 100 trillion shareIds on a single device before you'd have a 1% chance of a collision.
 */
export const getShareId = (team: Team): ShareId =>
  base58.encode(base64.decode(team.id)).slice(0, 12) as ShareId
