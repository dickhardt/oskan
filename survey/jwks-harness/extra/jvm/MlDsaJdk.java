// Control: verify the ML-DSA-44 ID Token directly with the JDK, using the AKP key's raw `pub`
// wrapped in an X.509 SubjectPublicKeyInfo (same prefix as Keycloak's AKPUtils). Prints the provider.
import java.nio.charset.StandardCharsets; import java.nio.file.*; import java.security.*; import java.security.spec.X509EncodedKeySpec; import java.util.*; import java.util.regex.*;
public class MlDsaJdk {
  static final byte[] P44 = {48,-126,5,50,48,11,6,9,96,-122,72,1,101,3,4,3,17,3,-126,5,33,0};
  public static void main(String[] a) throws Exception {
    Path dir = Path.of(a[0]);
    String set = Files.readString(dir.resolve("sets/M-rsa-first.json"));
    Matcher m = Pattern.compile("\"pub\"\\s*:\\s*\"([^\"]+)\"").matcher(set); m.find();
    byte[] raw = Base64.getUrlDecoder().decode(m.group(1));
    byte[] spki = new byte[P44.length + raw.length]; System.arraycopy(P44, 0, spki, 0, P44.length); System.arraycopy(raw, 0, spki, P44.length, raw.length);
    PublicKey pk = KeyFactory.getInstance("ML-DSA").generatePublic(new X509EncodedKeySpec(spki));
    System.out.println("# java " + System.getProperty("java.vendor") + " " + System.getProperty("java.runtime.version") + "; pub " + raw.length + " bytes; key " + pk.getAlgorithm());
    for (String t : new String[]{"token-kid.jwt", "token-nokid.jwt"}) {
      String[] p = Files.readString(dir.resolve(t)).trim().split("\\.");
      Signature s = Signature.getInstance("ML-DSA-44"); s.initVerify(pk); s.update((p[0] + "." + p[1]).getBytes(StandardCharsets.US_ASCII));
      boolean ok = s.verify(Base64.getUrlDecoder().decode(p[2]));
      System.out.println("JDK Signature(ML-DSA-44)\t" + t + "\t" + (ok ? "VERIFIES" : "signature invalid") + "\tprovider=" + s.getProvider().getName() + " " + s.getProvider().getVersionStr());
    }
  }
}
