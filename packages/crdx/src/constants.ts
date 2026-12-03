import { type KeyScope } from './keyset/index.js'
import { type ValidationResult } from './validator/types.js'

// avoiding enums
export const SIGNATURE = 'SIGNATURE'
export const ENCRYPTION = 'ENCRYPTION'
export const SYMMETRIC = 'SYMMETRIC'
export const LINK_HASH = 'LINK_HASH'
export const KEY_ID = 'KEY_ID'

export const HashPurpose = {
  SIGNATURE,
  ENCRYPTION,
  SYMMETRIC,
  LINK_HASH,
  KEY_ID,
} as const

export const ROOT = 'ROOT'
export const MERGE = 'MERGE'
export const VALID = { isValid: true } as ValidationResult

export const EPHEMERAL_SCOPE: KeyScope = {
  type: 'EPHEMERAL',
  name: 'EPHEMERAL',
}

export const TIMESTAMP_FUZZ_FACTOR_MS = 1250 // 1.25 seconds (1250 milliseconds)
