import { createRequire } from 'module'; import fs from 'fs'; import http from 'http';
const [,, modDir, fixDir] = process.argv;
const req = createRequire(modDir + '/package.json');
const jwkToPem = req('jwk-to-pem'); const getPem = req('rsa-pem-from-mod-exp'); const jose4 = req('node-jose');
const jwksRsa = req('jwks-rsa'); const jose = await import(req.resolve('jose'));
const r = async (f) => { try { const v = await f(); return 'OK ' + (v ?? ''); } catch (e) { return 'THROW ' + (e.message||e).toString().slice(0,90); } };
for (const name of ['rsa_only','akp_first','akp_last','grease_kty_last','grease_crv_last']) {
  const set = JSON.parse(fs.readFileSync(`${fixDir}/${name}.json`));
  console.log(`\n## ${name}`);
  console.log(' jwk-to-pem loop over keys        :', await r(() => { set.keys.forEach(k => jwkToPem(k)); }));
  console.log(' jwk-to-pem({kty,n,e}) loop (AWS) :', await r(() => { set.keys.forEach(k => jwkToPem({kty:k.kty,n:k.n,e:k.e})); }));
  console.log(' jwk-to-pem(keys[0])              :', await r(() => { jwkToPem(set.keys[0]); }));
  console.log(' rsa-pem-from-mod-exp loop        :', await r(() => { set.keys.forEach(k => getPem(k.n, k.e)); }));
  console.log(' node-jose JWK.asKeyStore         :', await r(async () => { const ks = await jose4.JWK.asKeyStore(set); return ks.all().length + ' keys'; }));
  console.log(' jose createLocalJWKSet(kid=rsa1) :', await r(async () => { const g = jose.createLocalJWKSet(set); await g({alg:'RS256',kid:'rsa1'}); }));
  const srv = http.createServer((q, s) => { s.setHeader('content-type','application/json'); s.end(JSON.stringify(set)); });
  await new Promise(ok => srv.listen(0, ok));
  const c = new jwksRsa.JwksClient({ jwksUri: `http://127.0.0.1:${srv.address().port}/`, cache: false });
  console.log(' jwks-rsa getSigningKeys          :', await r(async () => (await c.getSigningKeys()).map(k=>k.kid).join(',')));
  console.log(' jwks-rsa getSigningKey(rsa1)     :', await r(async () => (await c.getSigningKey('rsa1')).kid));
  srv.close();
}
