import com.nimbusds.jose.*;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jwt.*;
import com.nimbusds.oauth2.sdk.id.*;
import com.nimbusds.openid.connect.sdk.Nonce;
import com.nimbusds.openid.connect.sdk.validators.IDTokenValidator;
import java.nio.file.*;

public class OidcSdkRun {
  public static void main(String[] a) throws Exception {
    Path dir = Paths.get(a[0]);
    String[] tokens = {"token-kid.jwt", "token-nokid.jwt"};
    try (var st = Files.list(dir.resolve("sets"))) {
      for (Path p : st.sorted().toList()) {
        String name = p.getFileName().toString().replace(".json", "");
        JWKSet set;
        try { set = JWKSet.parse(Files.readString(p)); }
        catch (Exception e) { System.out.println(name + "\tSET-PARSE-FAIL\t" + e.getMessage()); continue; }
        for (String t : tokens) {
          IDTokenValidator v = new IDTokenValidator(new Issuer("https://issuer.example"), new ClientID("client-1"), JWSAlgorithm.RS256, set);
          String r;
          try { v.validate(JWTParser.parse(Files.readString(dir.resolve(t))), new Nonce("n-0S6_WzA2Mj")); r = "PASS"; }
          catch (Exception e) { r = "FAIL\t" + e.getClass().getSimpleName() + ": " + e.getMessage(); }
          System.out.println(name + "\t" + t + "\t" + r);
        }
      }
    }
  }
}
