import java.nio.file.*; import java.net.*; import com.sun.net.httpserver.*;
public class G {
  public static void main(String[] a) throws Exception {
    String tok = b64("{\"alg\":\"RS256\",\"kid\":\"rsa1\"}")+"."+b64("{\"sub\":\"x\"}")+".AAAA";
    for (String n: new String[]{"rsa_only","akp_first","grease_kty_last","grease_crv_last"}) {
      byte[] body = Files.readAllBytes(Path.of(a[0], n+".json"));
      HttpServer s = HttpServer.create(new InetSocketAddress("127.0.0.1",0),0);
      s.createContext("/", ex -> { ex.getResponseHeaders().add("Content-Type","application/json"); ex.sendResponseHeaders(200, body.length); ex.getResponseBody().write(body); ex.close(); });
      s.start();
      String url = "http://127.0.0.1:"+s.getAddress().getPort()+"/certs";
      try { com.google.auth.oauth2.TokenVerifier.newBuilder().setCertificatesLocation(url).build().verify(tok); System.out.println(n+": OK"); }
      catch (Throwable e) { Throwable c=e; String chain=""; while(c!=null){ chain += c.getClass().getSimpleName()+"("+String.valueOf(c.getMessage()).replace(url,"<url>")+") <- "; c=c.getCause(); } System.out.println(n+": "+chain.substring(0,Math.min(260,chain.length()))); }
      s.stop(0);
    }
  }
  static String b64(String s){ return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes()); }
}
