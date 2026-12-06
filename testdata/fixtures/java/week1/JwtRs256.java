package fx;
import io.jsonwebtoken.Jwts;
import java.security.PrivateKey;
public class JwtRs256 {
  public static String token(PrivateKey key) {
    return Jwts.builder().subject("alice").signWith(key, Jwts.SIG.RS256).compact(); // EXPECT jwt_rs256
  }
}
