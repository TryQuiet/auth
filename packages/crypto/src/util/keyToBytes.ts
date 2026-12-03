import { base64 } from './base64.js'

export const keyToBytes = (x: string, encoding: Encoding = 'base64'): Uint8Array => {
  if (encoding === 'utf8') {
    return new TextEncoder().encode(x)
  }

  if (encoding === 'base64') {
    return base64.decode(x)
  }

  // ignore coverage
  throw new Error(`Unknown encoding: ${encoding as string}`)
}

type Encoding = 'base64' | 'utf8'
