import org.jose4j.jwk.*;
import org.jose4j.jws.*;
import java.nio.file.*;
import java.util.*;
// jose4j 0.9.7 parse + Quarkus 4.0.2 JsonWebKeySet/JsonWebKeyResolver selection, re-implemented (kid map, use filter, no-kid single key)
public class Jose4jRun {
  public static void main(String[] a) throws Exception {
    Path dir = Paths.get(a[0]);
    try (var st = Files.list(dir.resolve("sets"))) {
      for (Path p : st.sorted().toList()) {
        String name = p.getFileName().toString().replace(".json", "");
        JsonWebKeySet set;
        try { set = new JsonWebKeySet(Files.readString(p)); } catch (Exception e) { System.out.println(name + "\tSET-PARSE-FAIL\t" + e); continue; }
        List<String> parsed = new ArrayList<>();
        Map<String, java.security.Key> byKid = new HashMap<>();
        Map<String, List<java.security.Key>> noKid = new HashMap<>();
        for (JsonWebKey k : set.getJsonWebKeys()) {
          parsed.add(k.getKeyType() + ":" + k.getKeyId() + ":use=" + k.getUse());
          boolean supported = Set.of("RSA","EC","OKP").contains(k.getKeyType()) && (k.getUse() == null || "sig".equals(k.getUse()));
          if (!supported) continue;
          if (k.getKeyId() != null) byKid.put(k.getKeyId(), k.getKey());
          String x5t = ((PublicJsonWebKey) k).getX509CertificateSha1Thumbprint(true);
          String x5tS = ((PublicJsonWebKey) k).getX509CertificateSha256Thumbprint(true);
          if (k.getKeyId() == null && x5t == null && x5tS == null) noKid.computeIfAbsent(k.getKeyType(), x -> new ArrayList<>()).add(k.getKey());
        }
        for (String t : new String[]{"token-kid.jwt", "token-nokid.jwt"}) {
          JsonWebSignature jws = new JsonWebSignature();
          jws.setCompactSerialization(Files.readString(dir.resolve(t)));
          String kid = jws.getKeyIdHeaderValue();
          java.security.Key key = null; String r;
          if (kid != null) key = byKid.get(kid);
          else { var l = noKid.get(jws.getKeyType()); key = (l != null && l.size() == 1) ? l.get(0) : null; }
          if (key == null) r = "FAIL unresolvable (tryAll=false)";
          else { jws.setKey(key); r = jws.verifySignature() ? "PASS" : "FAIL bad signature"; }
          System.out.println(name + "\t" + t + "\tparsed=" + parsed + "\t" + r);
        }
      }
    }
  }
}
