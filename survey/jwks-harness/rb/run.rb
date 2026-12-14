require 'json/jwt'
require 'openid_connect'
require 'omniauth_openid_connect'
FX = ARGV[0]
tok = File.read(File.join(FX, 'id_token.jwt')).strip
tok_nokid = File.read(File.join(FX, 'id_token_nokid.jwt')).strip
def r
  v = yield
  "OK"
rescue Exception => e
  "FAIL #{e.class}: #{e.message[0,60]}"
end
sets = Dir[File.join(FX, '*.json')].map { |f| File.basename(f, '.json') }.sort
puts "json-jwt #{JSON::JWT::VERSION rescue Gem.loaded_specs['json-jwt'].version} openid_connect #{Gem.loaded_specs['openid_connect'].version} omniauth_openid_connect #{Gem.loaded_specs['omniauth_openid_connect'].version}"
sets.each do |s|
  raw = File.read(File.join(FX, s + '.json'))
  set_parse = r { JSON::JWK::Set.new(JSON.parse(raw)) }
  # A: openid_connect IdToken.decode(jwt, JWK::Set)
  a = r { OpenIDConnect::ResponseObject::IdToken.decode(tok, JSON::JWK::Set.new(JSON.parse(raw))) }
  # B: openid_connect discovery path: Fetcher.fetch => Set.new(parsed)[kid] then jwt.verify!(jwk)
  b = r {
    jwt = JSON::JWT.decode tok, :skip_verification
    jwk = JSON::JWK::Set.new(JSON.parse(raw))[jwt.kid] or raise JSON::JWK::Set::KidNotFound
    jwt.verify! jwk
  }
  # C: omniauth decode_id_token with client_jwk_signing_key = set
  mk = lambda { |t|
    st = OmniAuth::Strategies::OpenIDConnect.new(nil, client_jwk_signing_key: raw, discovery: false)
    st.send(:decode_id_token, t)
  }
  c = r { mk.call(tok) }
  d = r { mk.call(tok_nokid) }
  e = r { OpenIDConnect::ResponseObject::IdToken.decode(tok_nokid, JSON::JWK::Set.new(JSON.parse(raw))) }
  puts "%-26s parse=%s | oidc.decode(Set)=%s | oidc.discovery=%s | omniauth=%s | omniauth(no kid)=%s | oidc.decode(Set,no kid)=%s" % [s, set_parse, a, b, c, d, e]
end
# kid assignment for keys without kid
p JSON::JWK::Set.new(JSON.parse(File.read(File.join(FX,'P-no-kid.json'))))[0][:kid]
p JSON::JWK::Set.new(JSON.parse(File.read(File.join(FX,'S2.json'))))[0][:kid]
