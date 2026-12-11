<?php
// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0
// pqcscope fixture: PHP. "expect:" comments name the rule each line must produce.

use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\EC;
use Lcobucci\JWT\Signer;

$rsa = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA, 'private_key_bits' => 2048]); // expect: php-asymmetric-key RSA-2048
$weak = openssl_pkey_new(['private_key_bits' => 1024]); // expect: php-asymmetric-key RSA-1024
$ec = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']); // expect: php-asymmetric-key P-256
openssl_sign($data, $sig, $key); // expect: php-signature SHA1withRSA
openssl_sign($data, $sig, $key, OPENSSL_ALGO_SHA256); // expect: php-signature SHA256withRSA
$shared = openssl_pkey_derive($peer, $priv); // expect: php-key-agreement ECDH
$h1 = md5($password); // expect: php-weak-hash MD5
$h2 = sha1_file($path); // expect: php-weak-hash SHA-1
$h3 = hash('sha1', $data); // expect: php-weak-hash SHA-1
$h4 = \hash_hmac('md5', $data, $secret); // expect: php-weak-hash MD5
$c1 = openssl_encrypt($data, 'des-ede3-cbc', $k, 0, $iv); // expect: php-weak-cipher 3DES
$c2 = openssl_encrypt($data, 'aes-128-ecb', $k); // expect: php-weak-cipher AES/ECB/PKCS5Padding
$c3 = mcrypt_encrypt(MCRYPT_BLOWFISH, $k, $data, MCRYPT_MODE_CBC); // expect: php-weak-cipher Blowfish
$kp = sodium_crypto_box_keypair(); // expect: php-key-agreement X25519
$sk = sodium_crypto_sign_keypair(); // expect: php-signature Ed25519
$private = RSA::createKey(1024); // expect: php-asymmetric-key RSA-1024
$p256 = EC::createKey('secp256r1'); // expect: php-asymmetric-key P-256
$jwt = JWT::encode($payload, $key, 'RS256'); // expect: php-jwt-algorithm JWT RS256
$decoded = JWT::decode($jwt, new Key($pub, 'ES256')); // expect: php-jwt-algorithm JWT ES256
$signer = new Signer\Rsa\Sha256(); // expect: php-jwt-algorithm JWT RS256
$conf = ['private_key_type' => OPENSSL_KEYTYPE_DSA]; // expect: php-asymmetric-key DSA

// Not findings: comments, strings, safe algorithms, methods that share a name.
// md5($x); openssl_pkey_new();
# sha1($y);
/* hash('md5', $z); */
$s = "md5(\$a) and openssl_encrypt(\$d, 'des-cbc')";
$ok1 = hash('sha256', $data);
$ok2 = openssl_encrypt($data, 'aes-256-gcm', $k, 0, $iv, $tag);
$ok3 = $cache->hash('md5');
$ok4 = $obj->md5($x);
$ok5 = JWT::encode($payload, $key, 'HS256');
$ok6 = sodium_crypto_secretbox($m, $n, $k);
$doc = <<<EOT
md5(\$a) and sha1(\$b) in a heredoc
EOT;
#[Attribute]
class Marker {}
