// Vulnerable sample for pqcscope fixtures. Not production code.
const crypto = require('crypto');
const jwt = require('jsonwebtoken');

function generate() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
}

function sign(payload, key) {
  return jwt.sign(payload, key, { algorithm: 'RS256' });
}

module.exports = { generate, sign };
