# Helper APIs from handwritten-survey.md (ruby-jwt) against extra/gen.mjs fixture dirs.
# Usage: ruby rb_extra.rb <fxdir>...
require 'json'; require 'jwt'
puts "# ruby-jwt #{JWT::VERSION::STRING rescue JWT.gem_version}"
def r; v = yield; "OK#{v ? ' ' + v.to_s : ''}"; rescue => e; "THROW #{e.class}: #{e.message[0, 100]}"; end
ARGV.each do |d|
  tok = File.read(File.join(d, 'id_token.jwt')).strip
  Dir[File.join(d, 'sets', '*.json')].sort.each do |f|
    s = JSON.parse(File.read(f)); n = "#{File.basename(d)}/#{File.basename(f, '.json')}"
    puts "#{n}\tJWT.decode(jwks: JWK::Set)\t" + r { JWT.decode(tok, nil, true, algorithms: ['RS256'], jwks: JWT::JWK::Set.new(s)); 'verified' }
    puts "#{n}\tJWK::Set.new kids\t" + r { JWT::JWK::Set.new(s).keys.map { |k| k[:kid] }.inspect }
    puts "#{n}\tJWK.import loop, then rsa-1\t" + r { m = {}; s['keys'].each { |k| m[k['kid']] = JWT::JWK.import(k).verify_key }; JWT.decode(tok, m['rsa-1'], true, algorithm: 'RS256'); 'verified' }
  end
end
