package fx;
import java.security.*;
import java.security.spec.ECGenParameterSpec;
public class EcdsaSign {
  public static byte[] sign(byte[] data) throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair kp = kpg.generateKeyPair();
    Signature s = Signature.getInstance("SHA256withECDSA"); // EXPECT ecdsa_sign
    s.initSign(kp.getPrivate());
    s.update(data);
    return s.sign();
  }
}
