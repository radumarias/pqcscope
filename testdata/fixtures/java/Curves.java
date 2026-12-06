package fx;

import java.security.*;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.NamedParameterSpec;
import javax.crypto.KeyAgreement;
import javax.net.ssl.SSLParameters;

public class Curves {
  void curves(SSLParameters p) throws Exception {
    KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
    g.initialize(new ECGenParameterSpec("prime256v1"));
    g.initialize(new ECGenParameterSpec("secp384r1"));
    g.initialize(new ECGenParameterSpec("secp521r1"));
    g.initialize(new ECGenParameterSpec("secp256k1"));
    g.initialize(new ECGenParameterSpec("brainpoolP256r1"));
    g.initialize(new ECGenParameterSpec("P-256"));
    KeyPairGenerator.getInstance("XDH").initialize(new NamedParameterSpec("X25519"));
    KeyPairGenerator.getInstance("XDH").initialize(new NamedParameterSpec("X448"));
    KeyPairGenerator.getInstance("Ed25519");
    KeyPairGenerator.getInstance("EdDSA").initialize(new NamedParameterSpec("Ed448"));
    KeyAgreement.getInstance("XDH");
    p.setNamedGroups(new String[] {"X25519MLKEM768", "x25519"});
    System.setProperty("jdk.tls.namedGroups", "secp384r1, x25519");
  }

  String jwt() {
    return Jwts.builder().signWith(key, Jwts.SIG.ES256).compact()
        + Algorithm.RSA256(pub, priv) + Jwts.SIG.HS256;
  }
}
