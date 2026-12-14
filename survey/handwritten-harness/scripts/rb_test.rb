require 'json'; require 'jwt'
puts "ruby-jwt #{JWT::VERSION::STRING rescue JWT.gem_version}"
%w[rsa_only akp_first akp_last grease_kty_last grease_crv_last].each do |n|
  s = JSON.parse(File.read(File.join(ARGV[0], "#{n}.json")))
  r1 = begin; JWT::JWK::Set.new(s).keys.map { |k| k[:kid] }.inspect; rescue => e; "THROW #{e.class}: #{e.message[0,80]}"; end
  r2 = begin; s['keys'].each { |k| OpenSSL::PKey::RSA.new(JWT::JWK.import(k).public_key.to_pem) }; 'OK'; rescue => e; "THROW #{e.class}: #{e.message[0,80]}"; end
  puts "#{n}: JWK::Set.new => #{r1} | loop JWK.import => #{r2}"
end
