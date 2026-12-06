package fx;

import java.security.*;
import javax.crypto.*;

/* MessageDigest.getInstance("MD5") inside a block comment
   KeyPairGenerator.getInstance("RSA") */
public class CommentsAndNegatives {
  // Cipher.getInstance("DES")
  String doc = "call MessageDigest.getInstance(\"MD5\") to hash";
  void ok() throws Exception {
    MessageDigest.getInstance("SHA-256");
    MessageDigest.getInstance("SHA3-256");
    Cipher.getInstance("AES/GCM/NoPadding");
    Cipher.getInstance("AES_256/GCM/NoPadding");
    KeyGenerator kg = KeyGenerator.getInstance("AES");
    kg.init(256);
    KEM.getInstance("ML-KEM-768");
    KeyPairGenerator.getInstance("ML-KEM-768");
    KeyPairGenerator.getInstance("ML-DSA-65");
    Signature.getInstance("ML-DSA");
    Signature.getInstance("SLH-DSA-SHA2-128s");
    Mac.getInstance("HmacSHA512");
    String text = """
        Cipher.getInstance("RC4")
        """;
    String unresolved = System.getProperty("alg");
    MessageDigest.getInstance(unresolved);
  }
}
