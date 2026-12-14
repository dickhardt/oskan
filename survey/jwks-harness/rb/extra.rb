require 'json/jwt'
require 'openid_connect'
require 'omniauth_openid_connect'
FX = ARGV[0]
tok = File.read(File.join(FX, 'id_token.jwt')).strip
good = JSON.parse(File.read(File.join(FX, 'S0.json')))['keys'][0]
s3 = JSON.parse(File.read(File.join(FX, 'S3.json')))['keys'][0]
s1 = JSON.parse(File.read(File.join(FX, 'S1.json')))['keys'][0]
def r; yield; "OK"; rescue Exception => e; "FAIL #{e.class}: #{e.message[0,70]}"; end
def om(raw, t)
  st = OmniAuth::Strategies::OpenIDConnect.new(nil, client_jwk_signing_key: raw, discovery: false)
  st.send(:decode_id_token, t)
end
cases = {
  'dup kid: wrong RSA first' => [s3.merge('kid'=>'rsa-1'), good],
  'dup kid: good first'      => [good, s3.merge('kid'=>'rsa-1')],
  'AKP with kid rsa-1 first' => [s1.merge('kid'=>'rsa-1'), good],
  'x5c garbage on good key'  => [good.merge('x5c'=>['AAAA'])],
}
cases.each do |n, keys|
  raw = {keys: keys}.to_json
  puts "%-28s oidc.decode(Set)=%s | omniauth=%s" % [n, r { OpenIDConnect::ResponseObject::IdToken.decode(tok, JSON::JWK::Set.new(JSON.parse(raw))) }, r { om(raw, tok) }]
end
p JSON::JWK::Set.new(JSON.parse(File.read(File.join(FX,'P-no-kid.json')))).first[:kid]
p JSON::JWK::Set.new(JSON.parse(File.read(File.join(FX,'S2.json')))).first[:kid]
p JSON::JWK.new({'kty'=>'AKP','pub'=>'AAAA'})[:kid]
