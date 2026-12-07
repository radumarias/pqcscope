// Vulnerable sample for pqcscope fixtures. Not production code.
import java.security.KeyPair;
import java.security.KeyPairGenerator;

public class RsaKeygenTest {
    public static KeyPair generate() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }
}
