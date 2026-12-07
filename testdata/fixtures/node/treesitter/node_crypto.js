// Vulnerable sample for pqcscope fixtures. Not production code.
'use strict';
const crypto = require('node:crypto');
const { createHash, createHmac: hmac, generateKeyPairSync } = require('crypto');

const RSA_BITS = 1024;
const HASH = 'sha1';

function keys() {
  crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }); // EXPECT RSA-2048
  generateKeyPairSync('rsa', { modulusLength: RSA_BITS }); // EXPECT RSA-1024 broken
  crypto.generateKeyPair('rsa-pss', { modulusLength: 3072 }, () => {}); // EXPECT RSA-PSS
  crypto.generateKeyPairSync('dsa', { modulusLength: 2048 }); // EXPECT DSA
  crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' }); // EXPECT P-256 escalated
  crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' }); // EXPECT secp256k1
  crypto.generateKeyPairSync('ed25519'); // EXPECT Ed25519
  crypto.generateKeyPairSync('x25519'); // EXPECT X25519
  crypto.generateKeyPairSync('dh', { group: 'modp2' }); // EXPECT DH-1024
  crypto.generateKeyPairSync('ml-dsa-65'); // acceptable inventory only
}

function agree() {
  const ecdh = crypto.createECDH('prime256v1'); // EXPECT ECDH P-256
  const dh = crypto.getDiffieHellman('modp14'); // EXPECT DH-2048
  const dh2 = crypto.createDiffieHellman(512); // EXPECT DH-512 broken
  return [ecdh, dh, dh2];
}

function digests(data, key) {
  createHash('md5').update(data); // EXPECT MD5
  crypto.createHash(HASH).update(data); // EXPECT SHA-1 via const
  crypto.createHash('sha256').update(data); // strong: silent
  hmac('sha1', key).update(data); // EXPECT HmacSHA1
  crypto.createHmac('sha256', key); // strong: silent
  crypto.pbkdf2Sync('pw', 'salt', 1000, 32, 'sha1'); // EXPECT PBKDF2 SHA-1
  crypto.pbkdf2Sync('pw', 'salt', 1000, 32, 'sha512'); // strong: silent
}

function ciphers(key, iv) {
  crypto.createCipheriv('aes-128-gcm', key, iv); // EXPECT AES-128
  crypto.createCipheriv('aes-192-cbc', key, iv); // EXPECT AES-192
  crypto.createCipheriv('aes-256-gcm', key, iv); // AES-256: silent
  crypto.createCipheriv('aes-256-ecb', key, null); // EXPECT ECB
  crypto.createCipheriv('des-ede3-cbc', key, iv); // EXPECT 3DES
  crypto.createDecipheriv('des-cbc', key, iv); // EXPECT DES
  crypto.createCipheriv('rc4', key, null); // EXPECT RC4
  crypto.createCipheriv('chacha20-poly1305', key, iv); // silent
}

function signatures(priv, pub, data, sig) {
  crypto.createSign('RSA-SHA256').update(data).sign(priv); // EXPECT RSA signature
  crypto.createVerify('sha1').update(data).verify(pub, sig); // EXPECT SHA-1 signature
  crypto.sign('sha256', data, priv); // EXPECT classical signature
  crypto.sign(null, data, priv); // key type unknown (Ed25519 or ML-DSA): silent
  crypto.publicEncrypt(pub, data); // EXPECT RSA-OAEP
  crypto.privateEncrypt(priv, data); // EXPECT RSA PKCS#1
}

// Look-alikes that must stay silent.
const local = { createHash: (x) => x, generateKeyPairSync: (t) => t };
local.createHash('md5');
local.generateKeyPairSync('rsa');
const text = "crypto.createHash('md5') in a string";
/* crypto.generateKeyPairSync('rsa', { modulusLength: 1024 }) in a comment */

module.exports = { keys, agree, digests, ciphers, signatures, text };
