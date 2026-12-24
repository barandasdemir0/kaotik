# Ortak değerler (bindings/vectors/interop.txt) ve gidiş-dönüş. Çalıştırma: ruby bindings/ruby/test_kaotik.rb
require_relative "kaotik"

def check(ok, what) = (raise "FAILED: #{what}" unless ok)

def refused(what)
  yield
rescue Kaotik::Error
  nil
else
  raise "accepted: #{what}"
end

v = File.readlines(File.join(__dir__, "../vectors/interop.txt"), chomp: true)
        .reject { |l| l.empty? || l.start_with?("#") }.to_h { |l| n, h = l.split(" "); [n, [h].pack("H*")] }
msg, aad = v["message"], v["aad"]
pw, hash = v["password"].force_encoding("UTF-8"), v["password_hash"].force_encoding("UTF-8")

check Kaotik.open(v["key"], v["sealed"], aad) == msg, "open"
check Kaotik.open_from(v["kem_secret"], v["sealed_to"], aad) == msg, "open_from"
check Kaotik.verify(v["sign_public"], msg, v["signature"], aad), "verify"
check !Kaotik.verify(v["sign_public"], msg + "\0", v["signature"], aad), "verify refuses a changed message"
check Kaotik.slh_verify(v["slh_public"], msg, v["slh_signature"], aad), "slh_verify"
check Kaotik.verify_password(pw, hash) && !Kaotik.verify_password(pw + "x", hash), "verify_password"
check Kaotik.decrypt_with_password(v["password_file"], pw) == msg, "decrypt_with_password"
refused("open without the aad") { Kaotik.open(v["key"], v["sealed"]) }

key = Kaotik.generate_key
check key.bytesize == 32 && key != Kaotik.generate_key, "generate_key"
check Kaotik.open(key, Kaotik.seal(key, msg)) == msg, "seal"
check Kaotik.open(key, Kaotik.seal(key, "")) == "", "seal empty"
check Kaotik.open(key, Kaotik.seal(key, "a\0b")) == "a\0b", "embedded NUL"
refused("short key") { Kaotik.seal("short", msg) }
ks, kp = Kaotik.kem_keypair
check Kaotik.open_from(ks, Kaotik.seal_to(kp, msg, aad), aad) == msg, "seal_to"
ss, sp = Kaotik.sign_keypair
check Kaotik.verify(sp, msg, Kaotik.sign(ss, msg, aad), aad), "sign"
h = Kaotik.hash_password("çok gizli")
check Kaotik.verify_password("çok gizli", h) && !Kaotik.verify_password("cok gizli", h), "hash_password"
check Kaotik.decrypt_with_password(Kaotik.encrypt_with_password(msg, pw), pw) == msg, "encrypt_with_password"
puts "ruby binding OK"
