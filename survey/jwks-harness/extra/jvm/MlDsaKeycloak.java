// keycloak-core 26.8.2: JWKSUtils.getKeyWrappersForUse -> getKeyByKidAndAlg(kid, "ML-DSA-44")
// -> AsymmetricSignatureVerifierContext.verify (capability of keycloak-core with an AKP key).
// The broker path (OIDCIdentityProvider.verifySignature) first needs session.getProvider(SignatureProvider.class, alg);
// 26.8.2 registers no ML-DSA SignatureProviderFactory, so that step is reported separately.
import org.keycloak.common.crypto.CryptoIntegration; import org.keycloak.crypto.*; import org.keycloak.jose.jwk.*; import org.keycloak.util.*;
import java.nio.charset.StandardCharsets; import java.nio.file.*; import java.util.*;
public class MlDsaKeycloak {
  static final Set<String> REGISTERED = Set.of("RS256","RS384","RS512","HS256","HS384","HS512","ES256","ES384","ES512","PS256","PS384","PS512","EdDSA"); // services/.../META-INF/services/org.keycloak.crypto.SignatureProviderFactory at 26.8.2
  public static void main(String[] a) throws Exception {
    CryptoIntegration.init(MlDsaKeycloak.class.getClassLoader());
    Path dir = Paths.get(a[0]);
    try (var st = Files.list(dir.resolve("sets"))) {
      for (Path p : st.sorted().toList()) {
        String name = p.getFileName().toString().replace(".json", "");
        JSONWebKeySet jwks = JsonSerialization.readValue(Files.readString(p), JSONWebKeySet.class);
        PublicKeysWrapper w = JWKSUtils.getKeyWrappersForUse(jwks, JWK.Use.SIG, true);
        List<String> loaded = new ArrayList<>(); for (KeyWrapper k : w.getKeys()) loaded.add(k.getType() + ":" + k.getKid() + ":alg=" + k.getAlgorithm());
        for (String t : new String[]{"token-kid.jwt", "token-nokid.jwt"}) {
          String[] parts = Files.readString(dir.resolve(t)).trim().split("\\.");
          String hdr = new String(Base64.getUrlDecoder().decode(parts[0]), StandardCharsets.UTF_8);
          String kid = hdr.contains("\"kid\"") ? "pq-44" : null;
          String core, broker;
          KeyWrapper key = w.getKeyByKidAndAlg(kid, "ML-DSA-44");
          if (key == null) core = "FAIL key not found";
          else {
            try { boolean ok = new AsymmetricSignatureVerifierContext(key.cloneKey()).verify((parts[0] + "." + parts[1]).getBytes(StandardCharsets.UTF_8), Base64.getUrlDecoder().decode(parts[2]));
                  core = (ok ? "PASS" : "FAIL bad signature") + " (kid=" + key.getKid() + ", key " + key.getPublicKey().getClass().getSimpleName() + ")"; }
            catch (Exception e) { core = "FAIL " + e + (e.getCause() != null ? " <- " + e.getCause() : "") + "; publicKey=" + (key.getPublicKey() == null ? "null" : key.getPublicKey().getAlgorithm()); }
          }
          broker = REGISTERED.contains("ML-DSA-44") ? "provider present" : "FAIL signature provider not found for algorithm ML-DSA-44 (verifySignature returns false)";
          System.out.println(name + "\t" + t + "\tloaded=" + loaded + "\tcore verifier: " + core + "\tbroker path: " + broker);
        }
      }
    }
  }
}
