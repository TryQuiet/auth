import { base64 } from './base64.js'

export const keypairToBase64 = (keypair: KeyPair) => ({
  publicKey: base64.encode(keypair.publicKey),
  secretKey: base64.encode(keypair.privateKey),
})

export type KeyPair = {
  privateKey: Uint8Array
  publicKey: Uint8Array
}
