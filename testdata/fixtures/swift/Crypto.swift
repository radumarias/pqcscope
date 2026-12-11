// Copyright 2026 Radu Marias
// SPDX-License-Identifier: Apache-2.0
// pqcscope fixture: Swift. "expect:" comments name the rule each line must produce.
import CryptoKit
import CommonCrypto
import CryptoSwift
import Foundation
import JWTKit
import Security

func keys() throws {
    let signing = P256.Signing.PrivateKey() // expect: swift-cryptokit SHA256withECDSA
    let agree = P384.KeyAgreement.PrivateKey() // expect: swift-cryptokit P-384
    let ed = Curve25519.Signing.PrivateKey() // expect: swift-cryptokit Ed25519
    let x = Curve25519.KeyAgreement.PrivateKey() // expect: swift-cryptokit X25519
    let d1 = Insecure.MD5.hash(data: data) // expect: swift-cryptokit MD5
    let d2 = Insecure.SHA1.hash(data: data) // expect: swift-cryptokit SHA-1
    let attrs: [String: Any] = [kSecAttrKeyType as String: kSecAttrKeyTypeRSA, kSecAttrKeySizeInBits as String: 2048] // expect: swift-seckey RSA
    let ec = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom] // expect: swift-seckey EC
    let sig = SecKeyCreateSignature(key, .rsaSignatureMessagePKCS1v15SHA1, data as CFData, &error) // expect: swift-seckey SHA1withRSA
    let alg = SecKeyAlgorithm.ecdsaSignatureMessageX962SHA256 // expect: swift-seckey SHA256withECDSA
    CC_MD5(ptr, len, &digest) // expect: swift-weak-hash MD5
    CCCrypt(op, CCAlgorithm(kCCAlgorithm3DES), opts, k, kl, iv, i, il, o, ol, &moved) // expect: swift-weak-cipher 3DES
    let m = "abc".md5() // expect: swift-weak-hash MD5
    await signers.use(.rs256(key: rsaKey)) // expect: swift-jwt-algorithm JWT RS256
    let s2 = JWTSigner.es256(privateKey: pem) // expect: swift-jwt-algorithm JWT ES256
}

func notFindings() {
    // let k = P256.Signing.PrivateKey()
    /* CC_MD5(ptr, len, &digest) */
    let s = "Insecure.MD5 and kSecAttrKeyTypeRSA"
    let raw = """
    Curve25519.KeyAgreement.PrivateKey()
    """
    let ok = SHA256.hash(data: data)
    let sym = SymmetricKey(size: .bits256)
    let hk = HMAC<SHA256>.authenticationCode(for: data, using: sym)
    let h = signers.use(.hs256(key: secret))
}
