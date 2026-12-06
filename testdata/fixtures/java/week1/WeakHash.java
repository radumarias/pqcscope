package fx;
import java.security.MessageDigest;
public class WeakHash {
  public static byte[] h(byte[] d) throws Exception {
    MessageDigest md = MessageDigest.getInstance("MD5"); // EXPECT weak_hash
    return md.digest(d);
  }
}
