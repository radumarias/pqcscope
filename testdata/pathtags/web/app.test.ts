// Vulnerable sample for pqcscope path-tag fixtures. Not production code.
const crypto = require('crypto');
module.exports = () => crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
