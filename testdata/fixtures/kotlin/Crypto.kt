// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0
// pqcscope fixture: Kotlin. "expect:" comments name the rule each line must produce.
package demo

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import com.auth0.jwt.algorithms.Algorithm
import io.jsonwebtoken.Jwts
import io.jsonwebtoken.SignatureAlgorithm
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.RSAKeyGenParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement

fun keys() {
    val kpg = KeyPairGenerator.getInstance("RSA") // expect: java-jca-key-pair RSA
    val c = Cipher.getInstance("DES/CBC/PKCS5Padding") // expect: java-jca-cipher DES
    val md = MessageDigest.getInstance("MD5") // expect: java-jca-digest MD5
    val sig = Signature.getInstance("SHA256withECDSA") // expect: java-jca-signature SHA256withECDSA
    val ka = KeyAgreement.getInstance("ECDH") // expect: java-jca-key-agreement ECDH
    val ok = MessageDigest.getInstance("SHA-256") // expect: java-jca-digest SHA-256
    val spec = ECGenParameterSpec("secp256r1") // expect: kotlin-key-spec P-256
    val rsa = RSAKeyGenParameterSpec(1024, RSAKeyGenParameterSpec.F4) // expect: kotlin-key-spec RSA-1024
    val ak = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore") // expect: kotlin-android-keystore EC
    val d = KeyGenParameterSpec.Builder("k", KeyProperties.PURPOSE_SIGN).setDigests(KeyProperties.DIGEST_SHA1) // expect: kotlin-android-keystore SHA-1
    val a = Algorithm.RSA256(pub, priv) // expect: java-jwt-algorithm JWT RSA256
    val j = Jwts.builder().signWith(key, SignatureAlgorithm.ES256) // expect: java-jwt-algorithm JWT ES256
}

fun notFindings() {
    // Cipher.getInstance("RC4")
    /* MessageDigest.getInstance("MD5") */
    val s = "Cipher.getInstance(\"RC4\")"
    val raw = """KeyPairGenerator.getInstance("RSA")"""
    val ch = 'x'
    val h = Algorithm.HMAC256(secret)
    val p = KeyProperties.KEY_ALGORITHM_AES
}
