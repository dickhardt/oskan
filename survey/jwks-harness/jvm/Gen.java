// JDK-only generator: RSA key rsa-1, RS256 ID Tokens, JWK Set variants.
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.*;
import java.security.interfaces.*;
import java.util.*;

public class Gen {
  static String b64(byte[] b) { return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }
  static byte[] unsigned(BigInteger i) { byte[] b = i.toByteArray(); return (b[0] == 0 && b.length > 1) ? Arrays.copyOfRange(b, 1, b.length) : b; }
  static String rand(int n) { byte[] b = new byte[n]; new SecureRandom().nextBytes(b); return b64(b); }

  public static void main(String[] a) throws Exception {
    Path out = Paths.get(a[0]);
    Files.createDirectories(out.resolve("sets"));
    KeyPairGenerator g = KeyPairGenerator.getInstance("RSA"); g.initialize(2048);
    KeyPair kp = g.generateKeyPair();
    RSAPublicKey pub = (RSAPublicKey) kp.getPublic();
    String n = b64(unsigned(pub.getModulus())), e = b64(unsigned(pub.getPublicExponent()));
    KeyPair kp2 = g.generateKeyPair();
    String n2 = b64(unsigned(((RSAPublicKey) kp2.getPublic()).getModulus()));
    long now = System.currentTimeMillis() / 1000;
    String claims = "{\"iss\":\"https://issuer.example\",\"sub\":\"u1\",\"aud\":\"client-1\",\"iat\":" + now + ",\"exp\":" + (now + 864000) + ",\"nonce\":\"n-0S6_WzA2Mj\"}";
    for (String[] t : new String[][]{{"token-kid.jwt", "{\"alg\":\"RS256\",\"kid\":\"rsa-1\",\"typ\":\"JWT\"}"},
                                     {"token-nokid.jwt", "{\"alg\":\"RS256\",\"typ\":\"JWT\"}"}}) {
      String si = b64(t[1].getBytes(StandardCharsets.UTF_8)) + "." + b64(claims.getBytes(StandardCharsets.UTF_8));
      Signature s = Signature.getInstance("SHA256withRSA"); s.initSign(kp.getPrivate()); s.update(si.getBytes(StandardCharsets.US_ASCII));
      Files.writeString(out.resolve(t[0]), si + "." + b64(s.sign()));
    }
    String core = "\"n\":\"" + n + "\",\"e\":\"" + e + "\"";
    String rsa1 = "{\"kty\":\"RSA\",\"kid\":\"rsa-1\",\"alg\":\"RS256\",\"use\":\"sig\"," + core + "}";
    String s1 = "{\"kty\":\"AKP\",\"alg\":\"ML-DSA-65\",\"kid\":\"pq-1\",\"use\":\"sig\",\"pub\":\"" + rand(1952) + "\"}";
    String s2 = "{\"kty\":\"urn:openid:params:oskan:grease:4c7e\",\"kid\":\"grease-1\",\"alg\":\"urn:openid:params:oskan:grease:a05d\",\"x\":\"q83vEjRWeJA\"}";
    String s3 = "{\"kty\":\"RSA\",\"kid\":\"grease-2\",\"alg\":\"urn:openid:params:oskan:grease:77f1\",\"n\":\"" + rand(256) + "\",\"e\":\"AQAB\"}";
    String s4 = "{\"kty\":\"EC\",\"kid\":\"grease-3\",\"crv\":\"urn:openid:params:oskan:grease:19c3\",\"x\":\"" + rand(32) + "\",\"y\":\"" + rand(32) + "\"}";
    Map<String, String> sets = new LinkedHashMap<>();
    sets.put("S0-baseline", "[" + rsa1 + "]");
    sets.put("S1-akp-first", "[" + s1 + "," + rsa1 + "]");
    sets.put("S2-kty-first", "[" + s2 + "," + rsa1 + "]");
    sets.put("S3-alg-first", "[" + s3 + "," + rsa1 + "]");
    sets.put("S4-crv-first", "[" + s4 + "," + rsa1 + "]");
    sets.put("S1-akp-last", "[" + rsa1 + "," + s1 + "]");
    sets.put("S2-kty-last", "[" + rsa1 + "," + s2 + "]");
    sets.put("S3-alg-last", "[" + rsa1 + "," + s3 + "]");
    sets.put("S4-crv-last", "[" + rsa1 + "," + s4 + "]");
    String base = "{\"kty\":\"RSA\",\"kid\":\"rsa-1\",";
    sets.put("P-use-enc", "[" + base + "\"alg\":\"RS256\",\"use\":\"enc\"," + core + "}]");
    sets.put("P-use-unknown", "[" + base + "\"alg\":\"RS256\",\"use\":\"urn:x:grease\"," + core + "}]");
    sets.put("P-no-use-no-ops", "[" + base + "\"alg\":\"RS256\"," + core + "}]");
    sets.put("P-ops-verify-only", "[" + base + "\"alg\":\"RS256\",\"key_ops\":[\"verify\"]," + core + "}]");
    sets.put("P-ops-sign-only", "[" + base + "\"alg\":\"RS256\",\"key_ops\":[\"sign\"]," + core + "}]");
    sets.put("P-ops-encrypt-only", "[" + base + "\"alg\":\"RS256\",\"key_ops\":[\"encrypt\"]," + core + "}]");
    sets.put("P-ops-unknown-only", "[" + base + "\"alg\":\"RS256\",\"key_ops\":[\"urn:x:grease\"]," + core + "}]");
    sets.put("P-use-sig-ops-verify", "[" + base + "\"alg\":\"RS256\",\"use\":\"sig\",\"key_ops\":[\"verify\"]," + core + "}]");
    sets.put("P-use-sig-ops-encrypt", "[" + base + "\"alg\":\"RS256\",\"use\":\"sig\",\"key_ops\":[\"encrypt\"]," + core + "}]");
    sets.put("P-use-enc-ops-verify", "[" + base + "\"alg\":\"RS256\",\"use\":\"enc\",\"key_ops\":[\"verify\"]," + core + "}]");
    sets.put("P-alg-RS384", "[" + base + "\"alg\":\"RS384\",\"use\":\"sig\"," + core + "}]");
    sets.put("P-alg-absent", "[" + base + "\"use\":\"sig\"," + core + "}]");
    sets.put("P-kid-other", "[{\"kty\":\"RSA\",\"kid\":\"other\",\"alg\":\"RS256\",\"use\":\"sig\"," + core + "}]");
    sets.put("P-kid-absent", "[{\"kty\":\"RSA\",\"alg\":\"RS256\",\"use\":\"sig\"," + core + "}]");
    sets.put("P-dup-kid-wrong-first", "[{\"kty\":\"RSA\",\"kid\":\"rsa-1\",\"alg\":\"RS256\",\"use\":\"sig\",\"n\":\"" + n2 + "\",\"e\":\"AQAB\"}," + rsa1 + "]");
    sets.put("P-unreg-members", "[" + base + "\"alg\":\"RS256\",\"use\":\"sig\",\"issuer\":\"https://issuer.example\",\"cloud_instance_name\":\"microsoftonline.com\"," + core + "}]");
    sets.put("P-x5c-garbage", "[" + base + "\"alg\":\"RS256\",\"use\":\"sig\",\"x5c\":[\"AAAA\"]," + core + "}]");
    sets.put("P-kty-oct-first", "[{\"kty\":\"oct\",\"kid\":\"hs\",\"k\":\"" + rand(32) + "\"}," + rsa1 + "]");
    for (var en : sets.entrySet())
      Files.writeString(out.resolve("sets").resolve(en.getKey() + ".json"), "{\"keys\":" + en.getValue() + "}");
  }
}
