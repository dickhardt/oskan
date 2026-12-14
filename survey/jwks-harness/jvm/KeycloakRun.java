import org.keycloak.common.crypto.CryptoIntegration;
import org.keycloak.crypto.*;
import org.keycloak.jose.jwk.*;
import org.keycloak.util.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
// keycloak-core 26.8.2: JSONWebKeySet (Jackson) -> JWKSUtils.getKeyWrappersForUse -> PublicKeysWrapper.getKeyByKidAndAlg
// + OIDCIdentityProvider.verifySignature / SignatureProvider.checkKeyForVerification re-implemented; AsymmetricSignatureVerifierContext.verify from core.
public class KeycloakRun {
  public static void main(String[] a) throws Exception {
    CryptoIntegration.init(KeycloakRun.class.getClassLoader());
    Path dir = Paths.get(a[0]);
    boolean useWhenNull = !"inline".equals(a.length > 1 ? a[1] : "");
    try (var st = Files.list(dir.resolve("sets"))) {
      for (Path p : st.sorted().toList()) {
        String name = p.getFileName().toString().replace(".json", "");
        PublicKeysWrapper w;
        try {
          JSONWebKeySet jwks = JsonSerialization.readValue(Files.readString(p), JSONWebKeySet.class);
          w = JWKSUtils.getKeyWrappersForUse(jwks, JWK.Use.SIG, useWhenNull);
        } catch (Throwable e) { System.out.println(name + "\tSET-LOAD-FAIL\t" + e); continue; }
        List<String> loaded = new ArrayList<>();
        for (KeyWrapper k : w.getKeys()) loaded.add(k.getType() + ":" + k.getKid() + ":alg=" + k.getAlgorithm());
        for (String t : new String[]{"token-kid.jwt", "token-nokid.jwt"}) {
          String jwt = Files.readString(dir.resolve(t)).trim();
          String[] parts = jwt.split("\\.");
          String hdr = new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8);
          String kid = hdr.contains("\"kid\"") ? "rsa-1" : null;
          String r;
          KeyWrapper key = w.getKeyByKidAndAlg(kid, "RS256");
          if (key == null) r = "FAIL key not found";
          else {
            key = key.cloneKey();
            if (key.getAlgorithm() == null) key.setAlgorithm("RS256");
            if (!"RSA".equals(key.getType()) || !"RS256".equals(key.getAlgorithmOrDefault())) r = "FAIL checkKeyForVerification (key alg=" + key.getAlgorithm() + ")";
            else {
              try { r = new AsymmetricSignatureVerifierContext(key).verify((parts[0] + "." + parts[1]).getBytes(StandardCharsets.UTF_8), Base64.getUrlDecoder().decode(parts[2])) ? "PASS (kid=" + key.getKid() + ")" : "FAIL bad signature (kid=" + key.getKid() + ")"; }
              catch (Exception e) { r = "FAIL " + e; }
            }
          }
          System.out.println(name + "\t" + t + "\tloaded=" + loaded + "\t" + r);
        }
      }
    }
  }
}
