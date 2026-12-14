// Google google-auth-library-oauth2-http TokenVerifier and auth0 jwks-rsa-java against JWK Sets.
// Replaces hr/javatest/G.java, whose token had a fake signature ("AAAA"), so its rsa_only control failed.
// The RSA key that signs is generated here at run time; its n/e replace those of the signing key
// (kid "rsa1" in hr/fixtures, kid "rsa-1" in extra/fx). All other keys are kept as written.
// Usage: java -cp <jars> GHelpers.java <hr/fixtures> <extra/fx> [google|jwksrsa|both]
import com.google.gson.*;
import com.sun.net.httpserver.HttpServer;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.interfaces.RSAPublicKey;
import java.util.*;

public class GHelpers {
  static String b64(byte[] b) { return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }
  static byte[] unsigned(BigInteger i) { byte[] b = i.toByteArray(); return (b[0] == 0 && b.length > 1) ? Arrays.copyOfRange(b, 1, b.length) : b; }
  static Map<Integer, KeyPair> kps = new HashMap<>();
  static KeyPair kp(int bits) throws Exception {
    if (!kps.containsKey(bits)) { KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(bits); kps.put(bits, g.generateKeyPair()); }
    return kps.get(bits);
  }
  static String token(KeyPair kp, String kid) throws Exception {
    long now = System.currentTimeMillis() / 1000;
    String h = "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"" + kid + "\"}";
    String c = "{\"iss\":\"https://issuer.example\",\"aud\":\"client-1\",\"sub\":\"user-1\",\"iat\":" + now + ",\"exp\":" + (now + 3600) + "}";
    String si = b64(h.getBytes(StandardCharsets.UTF_8)) + "." + b64(c.getBytes(StandardCharsets.UTF_8));
    Signature s = Signature.getInstance("SHA256withRSA"); s.initSign(kp.getPrivate()); s.update(si.getBytes(StandardCharsets.US_ASCII));
    return si + "." + b64(s.sign());
  }
  // Replace n/e of the key with the given kid; optionally apply an edit to keys by kid.
  static String rewrite(String json, String kid, KeyPair kp, Map<String, Map<String, String>> edits) {
    JsonObject set = JsonParser.parseString(json).getAsJsonObject();
    RSAPublicKey pub = (RSAPublicKey) kp.getPublic();
    for (JsonElement e : set.getAsJsonArray("keys")) {
      JsonObject k = e.getAsJsonObject();
      String id = k.has("kid") ? k.get("kid").getAsString() : null;
      if (kid.equals(id)) { k.addProperty("n", b64(unsigned(pub.getModulus()))); k.addProperty("e", b64(unsigned(pub.getPublicExponent()))); }
      if (edits != null && edits.containsKey(id)) edits.get(id).forEach(k::addProperty);
    }
    return set.toString();
  }
  record Case(String name, String set, String token, String kid, KeyPair kp) {}

  public static void main(String[] a) throws Exception {
    Path hr = Path.of(a[0]), fx = Path.of(a[1]);
    String mode = a.length > 2 ? a[2] : "both";
    List<Case> cases = new ArrayList<>();
    KeyPair k2 = kp(2048);
    for (String n : new String[]{"rsa_only", "akp_first", "akp_last", "grease_kty_last", "grease_crv_last"})
      cases.add(new Case("hr/" + n, rewrite(Files.readString(hr.resolve(n + ".json")), "rsa1", k2, null), token(k2, "rsa1"), "rsa1", k2));
    for (String n : new String[]{"S0", "K3-3072-first", "K3-3072-last", "U-use-first", "U-use-last", "O-oskan-rsa-first", "O-oskan-rsa-last"})
      cases.add(new Case("k2048/" + n, rewrite(Files.readString(fx.resolve("k2048/" + n + ".json")), "rsa-1", k2, null), token(k2, "rsa-1"), "rsa-1", k2));
    // variant: the GREASE `use` key also carries alg RS256 (separates `alg` handling from `use` handling)
    Map<String, Map<String, String>> addAlg = Map.of("grease-4", Map.of("alg", "RS256"));
    for (String n : new String[]{"U-use-first", "U-use-last"})
      cases.add(new Case("k2048/" + n + "+alg-RS256", rewrite(Files.readString(fx.resolve("k2048/" + n + ".json")), "rsa-1", k2, addAlg), token(k2, "rsa-1"), "rsa-1", k2));
    // extra/fx/k2048-ualg: the same GREASE `use` key with "alg":"RS256" written into the fixture
    if (Files.isDirectory(fx.resolve("k2048-ualg")))
      for (String n : new String[]{"U-use-alg-first", "U-use-alg-last"})
        cases.add(new Case("k2048-ualg/" + n, rewrite(Files.readString(fx.resolve("k2048-ualg/" + n + ".json")), "rsa-1", k2, null), token(k2, "rsa-1"), "rsa-1", k2));
    // extra/fx/k2048-members: a key with no `alg`, with `key_ops`, and the full set with both
    if (Files.isDirectory(fx.resolve("k2048-members")))
      for (String n : new String[]{"A-noalg-first", "A-noalg-last", "K-keyops-first", "K-keyops-last", "O6-first", "O6-last"})
        cases.add(new Case("k2048-members/" + n, rewrite(Files.readString(fx.resolve("k2048-members/" + n + ".json")), "rsa-1", k2, null), token(k2, "rsa-1"), "rsa-1", k2));
    for (int bits : new int[]{3072, 4096}) {
      KeyPair k = kp(bits);
      cases.add(new Case("k" + bits + "/S0", rewrite(Files.readString(fx.resolve("k" + bits + "/S0.json")), "rsa-1", k, null), token(k, "rsa-1"), "rsa-1", k));
    }
    Path tmp = Files.createTempDirectory(Path.of(System.getProperty("java.io.tmpdir")), "jwks");
    for (Case c : cases) {
      String g = "-", j1 = "-", j2 = "-";
      if (!mode.equals("jwksrsa")) g = google(c);
      if (!mode.equals("google")) {
        Path p = tmp.resolve(c.name.replace('/', '_') + ".json"); Files.writeString(p, c.set);
        j1 = r(() -> { var jwk = new com.auth0.jwk.UrlJwkProvider(p.toUri().toURL()).get(c.kid); return verify(c, jwk.getPublicKey()); });
        j2 = r(() -> { PublicKey mine = null; for (var k : new com.auth0.jwk.UrlJwkProvider(p.toUri().toURL()).getAll()) { PublicKey pk = k.getPublicKey(); if (c.kid.equals(k.getId())) mine = pk; } return verify(c, mine); });
      }
      System.out.println(c.name + "\tgoogle TokenVerifier=" + g + "\tjwks-rsa get(kid)=" + j1 + "\tjwks-rsa getAll()+getPublicKey()=" + j2);
    }
  }
  static String verify(Case c, PublicKey pk) throws Exception {
    String[] p = c.token.split("\\.");
    Signature s = Signature.getInstance("SHA256withRSA"); s.initVerify(pk); s.update((p[0] + "." + p[1]).getBytes(StandardCharsets.US_ASCII));
    if (!s.verify(Base64.getUrlDecoder().decode(p[2]))) throw new Exception("signature invalid");
    return "";
  }
  static String r(java.util.concurrent.Callable<Object> c) {
    try { c.call(); return "PASS"; } catch (Throwable e) { return "FAIL " + chain(e, null); }
  }
  static String chain(Throwable e, String url) {
    String s = ""; for (Throwable c = e; c != null; c = c.getCause()) { String m = String.valueOf(c.getMessage()); if (url != null) m = m.replace(url, "<url>"); s += c.getClass().getSimpleName() + "(" + m + ") <- "; }
    return s.substring(0, Math.min(300, s.length() - 4));
  }
  static String google(Case c) throws Exception {
    byte[] body = c.set.getBytes(StandardCharsets.UTF_8);
    HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    s.createContext("/", ex -> { ex.getResponseHeaders().add("Content-Type", "application/json"); ex.sendResponseHeaders(200, body.length); ex.getResponseBody().write(body); ex.close(); });
    s.start();
    String url = "http://127.0.0.1:" + s.getAddress().getPort() + "/certs";
    try {
      com.google.auth.oauth2.TokenVerifier.newBuilder().setCertificatesLocation(url).setIssuer("https://issuer.example").setAudience("client-1").build().verify(c.token);
      return "PASS";
    } catch (Throwable e) { return "FAIL " + chain(e, url); }
    finally { s.stop(0); }
  }
}
