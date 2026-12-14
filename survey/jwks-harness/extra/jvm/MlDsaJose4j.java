// jose4j 0.9.7: JsonWebKeySet parse, then JsonWebSignature.verifySignature with the JDK ML-DSA key set directly
// (jose4j has no AKP JWK type, so the key cannot come from the set).
import org.jose4j.jwk.*; import org.jose4j.jws.*; import java.nio.file.*; import java.security.*; import java.security.spec.X509EncodedKeySpec; import java.util.*; import java.util.regex.*;
public class MlDsaJose4j {
  static final byte[] P44 = {48,-126,5,50,48,11,6,9,96,-122,72,1,101,3,4,3,17,3,-126,5,33,0};
  public static void main(String[] a) throws Exception {
    Path dir = Paths.get(a[0]);
    try (var st = Files.list(dir.resolve("sets"))) {
      for (Path p : st.sorted().toList()) {
        String name = p.getFileName().toString().replace(".json", "");
        String json = Files.readString(p);
        List<String> parsed = new ArrayList<>(); for (JsonWebKey k : new JsonWebKeySet(json).getJsonWebKeys()) parsed.add(k.getKeyType() + ":" + k.getKeyId());
        Matcher m = Pattern.compile("\"pub\"\\s*:\\s*\"([^\"]+)\"").matcher(json); m.find();
        byte[] raw = Base64.getUrlDecoder().decode(m.group(1));
        byte[] spki = new byte[P44.length + raw.length]; System.arraycopy(P44, 0, spki, 0, P44.length); System.arraycopy(raw, 0, spki, P44.length, raw.length);
        PublicKey pk = KeyFactory.getInstance("ML-DSA").generatePublic(new X509EncodedKeySpec(spki));
        for (String t : new String[]{"token-kid.jwt", "token-nokid.jwt"}) {
          String r;
          try { JsonWebSignature jws = new JsonWebSignature(); jws.setCompactSerialization(Files.readString(dir.resolve(t)).trim()); jws.setKey(pk); r = jws.verifySignature() ? "PASS" : "FAIL bad signature"; }
          catch (Exception e) { r = "FAIL\t" + e.getClass().getSimpleName() + ": " + e.getMessage(); }
          System.out.println(name + "\t" + t + "\tparsed=" + parsed + "\tkey given directly\t" + r);
        }
      }
    }
  }
}
