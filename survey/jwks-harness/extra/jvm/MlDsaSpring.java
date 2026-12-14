// Spring Security 7.2.0 NimbusJwtDecoder.withJwkSetUri. SignatureAlgorithm has no ML-DSA constant, so the
// expected algorithm is set through jwtProcessorCustomizer (a JWSVerificationKeySelector for ML-DSA-44 over the
// decoder's own remote JWK source is not reachable from the builder; this replaces the selector with one over
// a JWK Set fetched the same way).
import com.nimbusds.jose.*; import com.nimbusds.jose.jwk.*; import com.nimbusds.jose.jwk.source.*; import com.nimbusds.jose.proc.*;
import com.sun.net.httpserver.HttpServer; import java.net.*; import java.nio.file.*; import java.util.*;
import org.springframework.security.oauth2.jwt.*;
public class MlDsaSpring {
  static volatile byte[] body;
  public static void main(String[] a) throws Exception {
    Path dir = Paths.get(a[0]);
    HttpServer srv = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    srv.createContext("/jwks", ex -> { ex.getResponseHeaders().add("Content-Type", "application/json"); ex.sendResponseHeaders(200, body.length); ex.getResponseBody().write(body); ex.close(); });
    srv.start();
    String uri = "http://127.0.0.1:" + srv.getAddress().getPort() + "/jwks";
    try (var st = Files.list(dir.resolve("sets"))) {
      for (Path p : st.sorted().toList()) {
        String name = p.getFileName().toString().replace(".json", "");
        body = Files.readAllBytes(p);
        for (String t : new String[]{"token-kid.jwt", "token-nokid.jwt"}) {
          String r;
          try {
            JWKSource<SecurityContext> src = new ImmutableJWKSet<>(JWKSet.load(new URL(uri)));
            JwtDecoder dec = NimbusJwtDecoder.withJwkSetUri(uri)
              .jwtProcessorCustomizer(pr -> pr.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.parse("ML-DSA-44"), src))).build();
            dec.decode(Files.readString(dir.resolve(t)).trim()); r = "PASS";
          } catch (Exception e) { r = "FAIL\t" + e.getClass().getSimpleName() + ": " + e.getMessage(); }
          System.out.println(name + "\t" + t + "\t" + r);
        }
      }
    }
    srv.stop(0);
  }
}
