import java.nio.file.*; import java.util.*;
public class T {
  static String r(java.util.concurrent.Callable<Object> c){ try { Object v=c.call(); return "OK "+(v==null?"":v); } catch(Throwable e){ return "THROW "+e.getClass().getSimpleName()+": "+String.valueOf(e.getMessage()).substring(0,Math.min(90,String.valueOf(e.getMessage()).length())); } }
  public static void main(String[] a) throws Exception {
    System.out.println("guava ImmutableMap.Builder.put(k,null): "+r(()->{ new com.google.common.collect.ImmutableMap.Builder<String,Object>().put("kid",null); return null;}));
    for (String n: new String[]{"rsa_only","akp_first","akp_last","grease_kty_last","grease_crv_last"}) {
      String json = Files.readString(Path.of(a[0], n+".json"));
      Path p = Path.of(a[0], n+".json");
      System.out.println("\n## "+n);
      System.out.println(" nimbus JWKSet.parse            : "+r(()->com.nimbusds.jose.jwk.JWKSet.parse(json).getKeys().stream().map(k->k.getKeyID()).toList()));
      System.out.println(" jwks-rsa UrlJwkProvider.getAll : "+r(()->new com.auth0.jwk.UrlJwkProvider(p.toUri().toURL()).getAll().stream().map(k->k.getId()).toList()));
      System.out.println(" jwks-rsa get(\"rsa1\").getPublicKey: "+r(()->{ new com.auth0.jwk.UrlJwkProvider(p.toUri().toURL()).get("rsa1").getPublicKey(); return null;}));
      System.out.println(" jwks-rsa getAll().forEach(getPublicKey): "+r(()->{ for (var k: new com.auth0.jwk.UrlJwkProvider(p.toUri().toURL()).getAll()) k.getPublicKey(); return null;}));
    }
  }
}
