import com.nimbusds.jose.*;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.jwk.source.*;
import com.nimbusds.jose.proc.*;
import com.nimbusds.jwt.proc.*;
import java.nio.file.*;
import java.util.*;

public class NimbusRun {
  public static void main(String[] a) throws Exception {
    Path dir = Paths.get(a[0]);
    String[] tokens = {"token-kid.jwt", "token-nokid.jwt"};
    try (var st = Files.list(dir.resolve("sets"))) {
      for (Path p : st.sorted().toList()) {
        String name = p.getFileName().toString().replace(".json", "");
        JWKSet set;
        try {
          set = JWKSet.parse(Files.readString(p));
        } catch (Exception e) {
          System.out.println(name + "\tSET-PARSE-FAIL\t" + e.getMessage());
          continue;
        }
        List<String> kids = new ArrayList<>();
        for (JWK k : set.getKeys()) kids.add(k.getKeyType() + ":" + k.getKeyID());
        for (String t : tokens) {
          String jwt = Files.readString(dir.resolve(t));
          DefaultJWTProcessor<SecurityContext> proc = new DefaultJWTProcessor<>();
          proc.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, new ImmutableJWKSet<>(set)));
          String r;
          try { proc.process(jwt, null); r = "PASS"; } catch (Exception e) { r = "FAIL\t" + e.getClass().getSimpleName() + ": " + e.getMessage(); }
          System.out.println(name + "\t" + t + "\tparsed=" + kids + "\t" + r);
        }
      }
    }
  }
}
