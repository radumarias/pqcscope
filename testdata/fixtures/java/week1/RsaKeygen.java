package fx;
import java.security.*;
public class RsaKeygen {
  public static KeyPair gen() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA"); // EXPECT rsa_keygen
    kpg.initialize(2048);
    return kpg.generateKeyPair();
  }
}
