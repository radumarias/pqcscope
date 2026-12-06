package fx;

import java.security.*;
import javax.crypto.*;

// Extra JCA patterns in the CBOMkit / sonar-cryptography sample style.
public class Extended {
  static final String SIG_ALG = "SHA1withRSA";
  static final String PREFIX = "SHA256";
  static final int BITS = 1024;

  void digests() throws Exception {
    MessageDigest.getInstance("SHA-1").digest(new byte[0]);
    byte[] h = java.security.MessageDigest.getInstance("MD2")
        .digest(new byte[0]);
    MessageDigest md = MessageDigest.getInstance("SHA-224");
    MessageDigest ok = MessageDigest.getInstance("SHA-512");
  }

  void keys() throws Exception {
    KeyPairGenerator weak = KeyPairGenerator.getInstance("RSA");
    weak.initialize(1024);
    KeyPairGenerator constSized = KeyPairGenerator.getInstance("RSA");
    constSized.initialize(BITS);
    KeyPairGenerator big = KeyPairGenerator.getInstance("RSA");
    big.initialize(3072);
    KeyPairGenerator.getInstance("RSA").initialize(512);
    KeyPairGenerator dh = KeyPairGenerator.getInstance("DH");
    dh.initialize(1024);
    KeyPairGenerator dsa = KeyPairGenerator.getInstance("DSA");
    KeyPairGenerator ec = KeyPairGenerator.getInstance("EC");
    ec.initialize(384);
    KeyGenerator kg128 = KeyGenerator.getInstance("AES");
    kg128.init(128);
    KeyGenerator kg256 = KeyGenerator.getInstance("AES");
    kg256.init(256);
  }

  void ciphers() throws Exception {
    Cipher.getInstance("RSA/ECB/PKCS1Padding");
    Cipher.getInstance("AES");
    Cipher.getInstance("AES/ECB/PKCS5Padding");
    Cipher.getInstance("DES/CBC/PKCS5Padding");
    Cipher.getInstance("DESede/CBC/PKCS5Padding");
    Cipher.getInstance("RC4");
    Cipher.getInstance("AES_128/GCM/NoPadding");
    Cipher.getInstance("AES_256/GCM/NoPadding");
  }

  void signatures() throws Exception {
    Signature.getInstance(SIG_ALG);
    Signature.getInstance(PREFIX + "withRSA");
    Signature.getInstance("SHA256withECDSA");
    Signature.getInstance("SHA256withDSA");
    Signature.getInstance("Ed25519");
    Signature.getInstance("MD5withRSA");
  }

  void agreement() throws Exception {
    KeyAgreement.getInstance("DH");
    KeyAgreement.getInstance("XDH");
    KeyAgreement.getInstance("ECDH");
  }

  void macs() throws Exception {
    Mac.getInstance("HmacMD5");
    Mac.getInstance("HmacSHA1");
    SecretKeyFactory.getInstance("PBKDF2WithHmacSHA1");
  }
}
