import { type Lockbox } from 'lockbox/index.js'

export const lockboxSummary = (l: Lockbox) =>
  `${l.recipient.name}(${trunc(l.recipient.keyId)}):${l.contents.name}#${l.contents.generation}`

const trunc = (s: string) => s.slice(0, 5)
