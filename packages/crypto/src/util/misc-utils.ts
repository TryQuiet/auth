import sodium, {
  type Uint8ArrayOutputFormat,
  type base64_variants as Base64Variant,
} from 'libsodium-wrappers-sumo'

/* These snake_case names mirror libsodium's public API. */
/* eslint unicorn/filename-case: off, @typescript-eslint/naming-convention: off */

export const randomBytes = (
  length: number,
  // Preserve the public libsodium-compatible API, including an explicit null format.
  // eslint-disable-next-line @typescript-eslint/ban-types
  outputFormat?: Uint8ArrayOutputFormat | null
): Uint8Array => {
  return sodium.randombytes_buf(length, outputFormat)
}

export const to_base64 = (bytes: Uint8Array, variant?: Base64Variant): string => {
  return sodium.to_base64(bytes, variant)
}

export const from_base64 = (str: string, variant?: Base64Variant): Uint8Array => {
  return sodium.from_base64(str, variant)
}

export const to_hex = (bytes: Uint8Array): string => {
  return sodium.to_hex(bytes)
}

export const from_hex = (str: string): Uint8Array => {
  return sodium.from_hex(str)
}

export const compare = (first: Uint8Array, second: Uint8Array): number => {
  return sodium.compare(first, second)
}

export type base64_variants = Base64Variant
export const { base64_variants } = sodium
