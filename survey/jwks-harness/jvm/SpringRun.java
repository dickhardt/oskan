import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.file.*;
import java.util.*;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.*;
// Same builder call as OidcIdTokenDecoderFactory.buildDecoder: NimbusJwtDecoder.withJwkSetUri(uri).jwsAlgorithm(RS256).build()
public class SpringRun {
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
          JwtDecoder dec = NimbusJwtDecoder.withJwkSetUri(uri).jwsAlgorithm(SignatureAlgorithm.RS256).build();
          String r;
          try { dec.decode(Files.readString(dir.resolve(t)).trim()); r = "PASS"; } catch (Exception e) { r = "FAIL\t" + e.getClass().getSimpleName() + ": " + e.getMessage(); }
          System.out.println(name + "\t" + t + "\t" + r);
        }
      }
    }
    srv.stop(0);
  }
}
