package fx;

public class NamedGroups {
  static void classical() {
    System.setProperty("jdk.tls.namedGroups", "secp384r1, x25519");
  }

  static void hybrid() {
    System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768, x25519");
  }
}
