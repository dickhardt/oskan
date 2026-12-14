// Nimbus JOSE+JWT / Nimbus OAuth SDK with the expected JWS algorithm set to ML-DSA-44 (JWSAlgorithm.parse).
// Usage: java -cp <nimbus [+ sdk]> MlDsaNimbus.java <fxdir> [jose|sdk]
import com.nimbusds.jose.*; import com.nimbusds.jose.jwk.*; import com.nimbusds.jose.jwk.source.*; import com.nimbusds.jose.proc.*; import com.nimbusds.jwt.proc.*; import java.nio.file.*; import java.util.*;
public class MlDsaNimbus {
  public static void main(String[] a) throws Exception {
    Path dir = Paths.get(a[0]); String mode = a.length > 1 ? a[1] : "jose";
    JWSAlgorithm alg = JWSAlgorithm.parse("ML-DSA-44");
    System.out.println("# JWSAlgorithm.parse(\"ML-DSA-44\") -> " + alg + " family-known=" + JWSAlgorithm.Family.SIGNATURE.contains(alg) + "; nimbus " + JWSAlgorithm.class.getPackage().getImplementationVersion());
    try (var st = Files.list(dir.resolve("sets"))) {
      for (Path p : st.sorted().toList()) {
        String name = p.getFileName().toString().replace(".json", "");
        JWKSet set = JWKSet.parse(Files.readString(p));
        List<String> kids = new ArrayList<>(); for (JWK k : set.getKeys()) kids.add(k.getKeyType() + ":" + k.getKeyID());
        for (String t : new String[]{"token-kid.jwt", "token-nokid.jwt"}) {
          String jwt = Files.readString(dir.resolve(t)).trim(); String r;
          try {
            if (mode.equals("sdk")) {
              new com.nimbusds.openid.connect.sdk.validators.IDTokenValidator(new com.nimbusds.oauth2.sdk.id.Issuer("https://issuer.example"), new com.nimbusds.oauth2.sdk.id.ClientID("client-1"), alg, set)
                .validate(com.nimbusds.jwt.JWTParser.parse(jwt), new com.nimbusds.openid.connect.sdk.Nonce("n-0S6_WzA2Mj"));
            } else {
              DefaultJWTProcessor<SecurityContext> proc = new DefaultJWTProcessor<>();
              proc.setJWSKeySelector(new JWSVerificationKeySelector<>(alg, new ImmutableJWKSet<>(set)));
              proc.process(jwt, null);
            }
            r = "PASS";
          } catch (Exception e) { r = "FAIL\t" + e.getClass().getSimpleName() + ": " + e.getMessage(); }
          System.out.println(name + "\t" + t + "\tparsed=" + kids + "\t" + r);
        }
      }
    }
  }
}
