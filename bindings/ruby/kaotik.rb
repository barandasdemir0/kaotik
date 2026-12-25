# Kaotik Ruby bağlaması: standart kütüphanedeki Fiddle ile, gem ya da derleme gerekmez.
# Kütüphane: cargo build --release --features ffi --lib. Yolu KAOTIK_LIB ile verin ya da varsayılan
# target/release konumu kullanılır.
#
#   require_relative "kaotik"
#   key = Kaotik.generate_key
#   ct = Kaotik.seal(key, "merhaba", "chat:1")
#   Kaotik.open(key, ct, "chat:1") # => "merhaba"
require "fiddle"

module Kaotik
  # code: 1 geçersiz argüman, 2 şifre çözme / doğrulama hatası, 3 iç hata.
  class Error < StandardError
    attr_reader :code

    def initialize(code)
      @code = code
      super({ 1 => "invalid argument", 2 => "crypto/authentication failure" }.fetch(code, "internal error"))
    end
  end

  LIB = Fiddle.dlopen(ENV["KAOTIK_LIB"] || File.expand_path(
    "../../target/release/" + (RUBY_PLATFORM =~ /mswin|mingw/ ? "kaotik.dll" : RUBY_PLATFORM =~ /darwin/ ? "libkaotik.dylib" : "libkaotik.so"),
    __dir__
  ))
  P = Fiddle::TYPE_VOIDP
  N = Fiddle::TYPE_SIZE_T
  BUF = Fiddle::SIZEOF_VOIDP + Fiddle::SIZEOF_SIZE_T

  def self.fn(name, inputs, outs)
    Fiddle::Function.new(LIB[name], [P, N] * inputs + [P] * outs, Fiddle::TYPE_INT)
  end
  private_class_method :fn

  FREE = Fiddle::Function.new(LIB["kaotik_buf_free"], [P], Fiddle::TYPE_VOID)
  F = {
    generate_key: fn("kaotik_generate_key", 0, 1), seal: fn("kaotik_seal", 3, 1), open: fn("kaotik_open", 3, 1),
    kem_keypair: fn("kaotik_kem_keypair", 0, 2), seal_to: fn("kaotik_seal_to", 3, 1), open_from: fn("kaotik_open_from", 3, 1),
    sign_keypair: fn("kaotik_sign_keypair", 0, 2), sign: fn("kaotik_sign", 3, 1), verify: fn("kaotik_verify", 4, 0),
    slh_keypair: fn("kaotik_slh_keypair", 0, 2), slh_sign: fn("kaotik_slh_sign", 3, 1), slh_verify: fn("kaotik_slh_verify", 4, 0),
    batch_verify: fn("kaotik_batch_verify", 5, 0),
    hash_password: fn("kaotik_hash_password", 1, 1), verify_password: fn("kaotik_verify_password", 2, 0),
    encrypt_aes: fn("kaotik_encrypt_aes", 2, 1), decrypt_aes: fn("kaotik_decrypt_aes", 2, 1)
  }.freeze

  # Girdiler (String, ikili) ve `outs` adet KaotikBuf ile çağırır; çıktılar ikili String olarak döner.
  def self.call(name, outs, *inputs)
    bufs = Array.new(outs) { Fiddle::Pointer.malloc(BUF, Fiddle::RUBY_FREE).tap { |b| b[0, BUF] = "\0" * BUF } }
    args = inputs.flat_map { |s| s = s.b; [s.empty? ? 0 : s, s.bytesize] }
    rc = F.fetch(name).call(*args, *bufs)
    return rc if outs.zero?

    begin
      raise Error, rc unless rc.zero?

      out = bufs.map do |b|
        ptr, len = b[0, BUF].unpack("J2")
        len.zero? ? "".b : Fiddle::Pointer.new(ptr)[0, len]
      end
      outs == 1 ? out[0] : out
    ensure
      bufs.each { |b| FREE.call(b) }
    end
  end
  private_class_method :call

  # 32 baytlık rastgele anahtar.
  def self.generate_key = call(:generate_key, 1)
  # XChaCha20-Poly1305. aad şifrelenmez ama doğrulanır; açarken aynısı verilmeli.
  def self.seal(key, msg, aad = "") = call(:seal, 1, key, msg, aad)
  def self.open(key, sealed, aad = "") = call(:open, 1, key, sealed, aad)
  # X25519 + ML-KEM-1024: [gizli, açık].
  def self.kem_keypair = call(:kem_keypair, 2)
  def self.seal_to(public_key, msg, aad = "") = call(:seal_to, 1, public_key, msg, aad)
  def self.open_from(secret_key, sealed, aad = "") = call(:open_from, 1, secret_key, sealed, aad)
  # Ed25519 + ML-DSA-87: [gizli, açık].
  def self.sign_keypair = call(:sign_keypair, 2)
  def self.sign(secret_key, msg, ctx = "") = call(:sign, 1, secret_key, msg, ctx)
  def self.verify(public_key, msg, sig, ctx = "") = call(:verify, 0, public_key, msg, ctx, sig) == 1
  # SLH-DSA (yalnızca özet işlevine dayanır; imzalama yavaştır): [gizli, açık].
  def self.slh_keypair = call(:slh_keypair, 2)
  def self.slh_sign(secret_key, msg, ctx = "") = call(:slh_sign, 1, secret_key, msg, ctx)
  def self.slh_verify(public_key, msg, sig, ctx = "") = call(:slh_verify, 0, public_key, msg, ctx, sig) == 1
  BATCH_SIGN = Fiddle::Function.new(LIB["kaotik_batch_sign"], [P, N, P, P, N, P, N, P, P], Fiddle::TYPE_INT)

  # Toplu imza: mesajlar tek hibrit imzayla imzalanır. [ortak başlık, mesajların sırasıyla kanıtları].
  BATCH_VERIFY_MANY = Fiddle::Function.new(LIB["kaotik_batch_verify_many"], [P, N, P, P, N, P, N, P, N, P, N], Fiddle::TYPE_INT)
  BATCH_MERGE = Fiddle::Function.new(LIB["kaotik_batch_merge"], [P, N, P, P, N, P], Fiddle::TYPE_INT)

  # C'nin (gösterici, uzunluk) dizileri; bayt dizileri blok süresince yan yana durur.
  def self.with_array(items)
    items = items.map(&:b)
    blob = items.join.b
    base = Fiddle::Pointer[blob]
    offs = items.each_with_object([0]) { |m, a| a << a.last + m.bytesize }
    ptrs = offs[0...-1].map { |o| (base + o).to_i }.pack("J*")
    lens = items.map(&:bytesize).pack("J*")
    yield ptrs.empty? ? 0 : ptrs, lens.empty? ? 0 : lens, items.size
  end
  private_class_method :with_array

  def self.buffers(count) = Array.new(count) { Fiddle::Pointer.malloc(BUF, Fiddle::RUBY_FREE).tap { |b| b[0, BUF] = "\0" * BUF } }
  private_class_method :buffers

  def self.bytes(s) = s.empty? ? 0 : s
  private_class_method :bytes

  def self.batch_sign(secret_key, msgs, ctx = "")
    bufs = buffers(2)
    key, c = secret_key.b, ctx.b
    rc = with_array(msgs) { |ptrs, lens, n| BATCH_SIGN.call(key, key.bytesize, ptrs, lens, n, bytes(c), c.bytesize, *bufs) }
    begin
      raise Error, rc unless rc.zero?

      header, out = bufs.map { |b| ptr, len = b[0, BUF].unpack("J2"); Fiddle::Pointer.new(ptr)[0, len] }
      proofs = []
      until out.empty?
        k = out.unpack1("N")
        proofs << out.byteslice(4, k)
        out = out.byteslice(4 + k..)
      end
      [header, proofs]
    ensure
      bufs.each { |b| FREE.call(b) }
    end
  end

  def self.batch_verify(public_key, msg, header, proof, ctx = "") = call(:batch_verify, 0, public_key, msg, ctx, header, proof) == 1

  # Birkaç mesajı birleşik kanıtla; proof boşsa toplu işin bütün mesajlarını (imza sırasıyla) kanıtsız doğrular.
  def self.batch_verify_many(public_key, msgs, header, proof = "", ctx = "")
    k, h, p, c = public_key.b, header.b, proof.b, ctx.b
    with_array(msgs) do |ptrs, lens, n|
      BATCH_VERIFY_MANY.call(bytes(k), k.bytesize, ptrs, lens, n, bytes(c), c.bytesize, bytes(h), h.bytesize, bytes(p), p.bytesize)
    end == 1
  end

  # Aynı toplu işin kanıtlarını tek kanıtta birleştirir (ortak düğümler bir kez).
  def self.batch_merge(header, proofs)
    out = buffers(1)[0]
    h = header.b
    rc = with_array(proofs) { |ptrs, lens, n| BATCH_MERGE.call(bytes(h), h.bytesize, ptrs, lens, n, out) }
    begin
      raise Error, rc unless rc.zero?

      ptr, len = out[0, BUF].unpack("J2")
      Fiddle::Pointer.new(ptr)[0, len]
    ensure
      FREE.call(out)
    end
  end

  # Argon2id PHC dizesi.
  def self.hash_password(password) = call(:hash_password, 1, password).force_encoding(Encoding::UTF_8)
  def self.verify_password(password, hash) = call(:verify_password, 0, password, hash) == 1
  # Parolalı şifreleme (Argon2id + AES-256-GCM).
  def self.encrypt_with_password(data, password) = call(:encrypt_aes, 1, data, password)
  def self.decrypt_with_password(data, password) = call(:decrypt_aes, 1, data, password)
end
