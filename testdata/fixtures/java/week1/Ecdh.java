package fx;
import java.security.*;
import javax.crypto.KeyAgreement;
public class Ecdh {
  public static byte[] agree(PrivateKey priv, PublicKey peer) throws Exception {
    KeyAgreement ka = KeyAgreement.getInstance("ECDH"); // EXPECT ecdh
    ka.init(priv);
    ka.doPhase(peer, true);
    return ka.generateSecret();
  }
}
