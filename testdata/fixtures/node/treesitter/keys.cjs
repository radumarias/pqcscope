// Vulnerable sample for pqcscope fixtures. Not production code.
const crypto = require('crypto');

const jwk = { kty: 'EC', crv: 'P-256', x: 'x', y: 'y' };
crypto.createPublicKey({ key: jwk, format: 'jwk' }); // EXPECT EC P-256 JWK
crypto.createCipher('aes-256-cbc', 'password'); // EXPECT legacy createCipher
