import bs58 from 'bs58'

/**
 * base58, for strings that people read or type, such as invitation seeds: the alphabet leaves
 * out characters that are easy to confuse, like `0`, `O`, `I` and `l`. Encoding and decoding take
 * time that grows with the square of the length, so use `base64` for keys and anything else that
 * only programs read.
 */
export const base58 = {
  encode: (b: Uint8Array) => bs58.encode(b),
  decode: (s: string) => bs58.decode(s),
  detect: (s: string) => /^[123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz]+$/.test(s),
}
