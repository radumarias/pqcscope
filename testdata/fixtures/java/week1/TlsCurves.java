package fx;
import javax.net.ssl.*;
public class TlsCurves {
  public static SSLParameters params() throws Exception {
    SSLContext ctx = SSLContext.getInstance("TLSv1.3");
    ctx.init(null, null, null);
    SSLParameters p = ctx.getDefaultSSLParameters();
    p.setNamedGroups(new String[] {"x25519", "secp256r1"}); // EXPECT tls_classical_groups
    return p;
  }
}
