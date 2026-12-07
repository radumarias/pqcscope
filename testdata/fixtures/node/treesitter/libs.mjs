// Vulnerable sample for pqcscope fixtures. Not production code.
import jwt from 'jsonwebtoken';
import * as jose from 'jose';
import forge from 'node-forge';
import NodeRSA from 'node-rsa';
import CryptoJS from 'crypto-js';
import MD5 from 'crypto-js/md5';
import elliptic from 'elliptic';
import nacl from 'tweetnacl';
import { p256 } from '@noble/curves/nist';
import { ed25519 } from '@noble/curves/ed25519';
import { sha1 } from '@noble/hashes/legacy';

const JWT_OPTS = { algorithms: ['RS256', 'HS256'] }; // EXPECT RS256 in a const options object

export function tokens(payload, key, token) {
  jwt.sign(payload, key, { algorithm: 'ES256' }); // EXPECT ES256
  jwt.sign(payload, key, { algorithm: 'HS256' }); // HMAC JWT: silent
  jwt.verify(token, key, JWT_OPTS);
}

export async function joseTokens(payload, key) {
  await new jose.SignJWT(payload).setProtectedHeader({ alg: 'PS384' }).sign(key); // EXPECT PS384
  await jose.generateKeyPair('EdDSA'); // EXPECT EdDSA
  await jose.importSPKI('pem', 'RSA-OAEP-256'); // EXPECT JWE RSA-OAEP-256
}

export function libs(data, key) {
  forge.pki.rsa.generateKeyPair({ bits: 2048 }); // EXPECT forge RSA
  forge.md.md5.create().update(data); // EXPECT forge MD5
  forge.cipher.createCipher('3DES-CBC', key); // EXPECT forge 3DES
  new NodeRSA({ b: 512 }); // EXPECT node-rsa 512
  CryptoJS.SHA1(data); // EXPECT crypto-js SHA1
  CryptoJS.AES.encrypt(data, key, { mode: CryptoJS.mode.ECB }); // EXPECT crypto-js ECB
  CryptoJS.SHA256(data); // silent
  MD5(data); // EXPECT crypto-js/md5
  const ec = new elliptic.ec('secp256k1'); // EXPECT elliptic secp256k1
  nacl.box.keyPair(); // EXPECT tweetnacl X25519
  nacl.sign.detached(data, key); // EXPECT tweetnacl Ed25519
  p256.sign(data, key); // EXPECT noble P-256
  ed25519.getPublicKey(key); // EXPECT noble Ed25519
  sha1(data); // EXPECT noble sha1
  return ec;
}
