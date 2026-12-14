import io.smallrye.jwk.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.util.*;
// SmallRye 6.0.0.Beta3 JsonWebKeySet.parse (over Nimbus 10.10) + Quarkus main JsonWebKeySet.initKeys / JsonWebKeyResolver.resolveKey re-implemented; JDK verify.
public class QuarkusMainRun {
  public static void main(String[] a) throws Exception {
    Path dir = Paths.get(a[0]);
    try (var st = Files.list(dir.resolve("sets"))) {
      for (Path p : st.sorted().toList()) {
        String name = p.getFileName().toString().replace(".json", "");
        io.smallrye.jwk.JsonWebKeySet set;
        try { set = io.smallrye.jwk.JsonWebKeySet.parse(Files.readString(p)); } catch (Exception e) { System.out.println(name + "\tSET-PARSE-FAIL\t" + e); continue; }
        List<String> parsed = new ArrayList<>();
        Map<String, Key> byKid = new HashMap<>();
        Map<String, List<Key>> noKid = new HashMap<>();
        for (JsonWebKey k : set.keys()) {
          parsed.add(k.keyType() + ":" + k.keyId() + ":use=" + k.keyUse());
          boolean supported = (k.keyType() == null || Set.of("RSA","EC","OKP").contains(k.keyType())) && ("sig".equals(k.keyUse()) || k.keyUse() == null);
          if (!supported) continue;
          Key key;
          try { key = ((AsymmetricJsonWebKey) k).publicKey(); } catch (JsonWebKeyException e) { parsed.add("(conversion-skipped " + k.keyId() + ")"); continue; }
          if (k.keyId() != null) byKid.put(k.keyId(), key);
          String x5t = k.x509CertificateThumbprint(), x5tS = k.x509CertificateS256Thumbprint();
          if (k.keyId() == null && x5t == null && x5tS == null && k.keyType() != null) noKid.computeIfAbsent(k.keyType(), x -> new ArrayList<>()).add(key);
        }
        for (String t : new String[]{"token-kid.jwt", "token-nokid.jwt"}) {
          String jwt = Files.readString(dir.resolve(t)).trim();
          String[] parts = jwt.split("\\.");
          String hdr = new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8);
          String kid = hdr.contains("\"kid\"") ? "rsa-1" : null;
          Key key; String r;
          if (kid != null) key = byKid.get(kid);
          else { var l = noKid.get("RSA"); key = (l != null && l.size() == 1) ? l.get(0) : null; }
          if (key == null) r = "FAIL unresolvable (tryAll=false)";
          else {
            try {
              Signature s = Signature.getInstance("SHA256withRSA"); s.initVerify((PublicKey) key);
              s.update((parts[0] + "." + parts[1]).getBytes(StandardCharsets.US_ASCII));
              r = s.verify(Base64.getUrlDecoder().decode(parts[2])) ? "PASS" : "FAIL bad signature";
            } catch (Exception e) { r = "FAIL " + e; }
          }
          System.out.println(name + "\t" + t + "\tparsed=" + parsed + "\t" + r);
        }
      }
    }
  }
}
