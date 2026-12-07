// Nothing in this file may be reported.
// crypto.createHash('md5') and generateKeyPairSync('rsa') in comments.
/* jwt.sign(payload, key, { algorithm: 'RS256' }) */
const createHash = (alg) => alg; // a local function, not node:crypto
createHash('md5');

function f(crypto) {
  // a parameter named crypto is not the global WebCrypto object
  return crypto.subtle.digest('SHA-1', new Uint8Array());
}

const jwt = { sign: () => 'x' };
jwt.sign({}, 'k', { algorithm: 'RS256' });
const doc = `generateKeyPairSync('rsa', { modulusLength: 1024 })`;
const re = /createCipheriv\('des'\)/;
module.exports = { f, doc, re };
