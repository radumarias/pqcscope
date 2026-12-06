package fx;
import java.security.MessageDigest;
import javax.crypto.*;
import javax.crypto.spec.*;
public class Negative {
  public static void ok(byte[] k, byte[] d) throws Exception {
    MessageDigest.getInstance("SHA-256").digest(d); // NEG sha256
    Mac m = Mac.getInstance("HmacSHA256"); m.init(new SecretKeySpec(k, "HmacSHA256")); m.doFinal(d); // NEG hmac
    Cipher c = Cipher.getInstance("AES/GCM/NoPadding"); // NEG aes_gcm
    c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(k, "AES"), new GCMParameterSpec(128, new byte[12]));
  }
}
