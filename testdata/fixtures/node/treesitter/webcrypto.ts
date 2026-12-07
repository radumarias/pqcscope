// Vulnerable sample for pqcscope fixtures. Not production code.
import { webcrypto } from 'node:crypto';

const subtle = webcrypto.subtle;
const RSA_OAEP: RsaHashedKeyGenParams = { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' };

export async function run(data: Uint8Array): Promise<void> {
  await subtle.generateKey(RSA_OAEP, true, ['encrypt', 'decrypt']); // EXPECT RSA-OAEP
  await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']); // EXPECT ECDSA P-256
  await subtle.generateKey({ name: 'ECDH', namedCurve: 'P-384' }, true, ['deriveBits']); // EXPECT ECDH P-384
  await subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 1024, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, true, ['sign']); // EXPECT RSA-1024
  await subtle.generateKey({ name: 'AES-GCM', length: 128 }, true, ['encrypt']); // EXPECT AES-128
  await subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt']); // AES-256: silent
  await subtle.generateKey('Ed25519', true, ['sign']); // EXPECT Ed25519
  await subtle.digest('SHA-1', data); // EXPECT SHA-1
  await subtle.digest('SHA-256', data); // silent
  await subtle.importKey('raw', data, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']); // EXPECT HMAC-SHA1
  await subtle.importKey('raw', data, 'PBKDF2', false, ['deriveKey']); // PBKDF2 without hash here: silent
  await globalThis.crypto.subtle.digest('SHA-1', data); // EXPECT global WebCrypto SHA-1
  await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-384' }, null as unknown as CryptoKey, data); // EXPECT ECDSA sign
}
