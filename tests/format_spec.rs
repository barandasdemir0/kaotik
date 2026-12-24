//! FORMAT.md §1–§3'ü sınar: v12 dosyası, kütüphanenin çözücüsü **kullanılmadan**, yalnızca
//! belgede yazan adımlarla (standart crate'ler + kaotik katmanların tersi) açılır. Belge ile kod
//! ayrışırsa bu test kırılır.
use aes_gcm::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::aead::AeadInOut;
use sha2::{Digest, Sha256};

const FX: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
const PASSWORD: &str = "kX9#vL2qT!m8Rz4$wP7n";
const CHUNK: usize = 1 << 20;
const RECORD: usize = CHUNK + 32;

/// §1: komut satırının parola dönüşümü.
fn cli_password(p: &str) -> String {
    let hex: String = Sha256::digest(p.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    format!("{p}|CTX:{}A1!", &hex[..16])
}

/// §3: kayıtları çözüp çerçeveli düz metni döndürür.
fn open_v12_by_spec(file: &[u8], password: &str) -> Vec<u8> {
    let salt: [u8; 32] = file[..32].try_into().unwrap();
    let mut master = [0u8; 32];
    argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(65536, 3, 1, Some(32)).unwrap(),
    )
    .hash_password_into(password.as_bytes(), &salt, &mut master)
    .unwrap();
    let hk = hkdf::Hkdf::<sha2::Sha512>::new(Some(&salt), &master);
    let key = |label: &str| {
        let mut k = [0u8; 32];
        hk.expand(label.as_bytes(), &mut k).unwrap();
        k
    };
    let k_kaos = key("kaotik v12 stealth cascade: chaos layers");
    let k_x = key("kaotik v12 stealth cascade: xchacha20-poly1305");
    let k_a = key("kaotik v12 stealth cascade: aes-256-gcm");

    let body = &file[32..];
    let n_records = body.len() / RECORD + 1; // son kayıt her zaman RECORD'dan kısadır
    let mut plain = Vec::new();
    for i in 0..n_records {
        let start = i * RECORD;
        let last = i == n_records - 1;
        let mut rec = body[start..if last { body.len() } else { start + RECORD }].to_vec();
        assert!(rec.len() >= 32 && (last || rec.len() == RECORD));
        let mut aad = Vec::new();
        aad.extend_from_slice(b"KAOS");
        aad.extend_from_slice(&12u16.to_le_bytes());
        aad.push(0x01);
        aad.extend_from_slice(&salt);
        aad.push(0x01);
        aad.extend_from_slice(&(i as u64).to_be_bytes());
        aad.push(last as u8);
        assert_eq!(aad.len(), 49);
        let mut idx = [0u8; 9];
        idx[..8].copy_from_slice(&(i as u64).to_be_bytes());
        idx[8] = last as u8;

        // AES-256-GCM (dış katman).
        let mut nonce = [0u8; 12];
        nonce[..9].copy_from_slice(&idx);
        let n = rec.len() - 16;
        let (b, t) = rec.split_at_mut(n);
        aes_gcm::Aes256Gcm::new((&k_a).into())
            .decrypt_in_place_detached((&nonce).into(), &aad, b, aes_gcm::Tag::from_slice(t))
            .expect("AES-GCM per FORMAT.md");
        // XChaCha20-Poly1305.
        let mut xn = [0u8; 24];
        xn[..9].copy_from_slice(&idx);
        let n = n - 16;
        let (b, t) = rec[..n + 16].split_at_mut(n);
        <chacha20poly1305::XChaCha20Poly1305 as chacha20poly1305::aead::KeyInit>::new((&k_x).into())
            .decrypt_inout_detached(&xn.into(), &aad, b.into(), t[..].try_into().unwrap())
            .expect("XChaCha20-Poly1305 per FORMAT.md");
        // Kaotik katmanlar (tuz = salt || i || son).
        let mut ks = salt.to_vec();
        ks.extend_from_slice(&idx);
        let mut c = rec[..n].to_vec();
        kaotik::chaotic::reverse_chaotic_xor_layers(&mut c, &k_kaos, &ks).unwrap();
        assert!(last || c.len() == CHUNK);
        plain.extend_from_slice(&c);
    }
    plain
}

/// §2: çerçeveleri ayrıştırır → (veri, imza var mı, toplam boy).
fn parse_frames(f: &[u8]) -> (Vec<u8>, bool) {
    let (mut pos, mut data, mut stage, mut signed) = (0usize, Vec::new(), 0u8, false);
    loop {
        let kind = f[pos];
        let len = u64::from_be_bytes(f[pos + 1..pos + 9].try_into().unwrap()) as usize;
        let payload = &f[pos + 9..pos + 9 + len];
        pos += 9 + len;
        // META(4)=0 < DATA(0)=1 < SIG(1)=2 < PAD(2)=3 < END(3)=4: sıra azalmaz.
        let rank = match kind {
            4 => 0,
            0 => 1,
            1 => 2,
            2 => 3,
            3 => 4,
            _ => panic!("unknown frame kind {kind}"),
        };
        assert!(rank >= stage && (rank != 0 || stage == 0), "frame order");
        stage = rank;
        match kind {
            0 => data.extend_from_slice(payload),
            1 => signed = true,
            2 => assert!(payload.iter().all(|&b| b == 0)),
            3 => {
                assert_eq!(len, 0);
                assert_eq!(pos, f.len(), "nothing after END");
                return (data, signed);
            }
            _ => {}
        }
    }
}

fn padme(l: u64) -> u64 {
    if l < 2 {
        return l;
    }
    let e = 63 - l.leading_zeros() as u64;
    let s = 64 - e.leading_zeros() as u64;
    let mask = (1u64 << (e - s)) - 1;
    (l + mask) & !mask
}

#[test]
fn v12_fixtures_open_with_the_published_spec() {
    let pw = cli_password(PASSWORD);
    for (file, want, signed) in [("msg.v12.kao", "msg.bin", true), ("empty.v12.kao", "empty.bin", false)] {
        let ct = std::fs::read(format!("{FX}/{file}")).unwrap();
        let framed = open_v12_by_spec(&ct, &pw);
        let (data, has_sig) = parse_frames(&framed);
        assert_eq!(data, std::fs::read(format!("{FX}/{want}")).unwrap(), "{file}");
        assert_eq!(has_sig, signed, "{file}");
        // Çerçeve akışı PADMÉ hedefinde biter (§2).
        assert_eq!(framed.len() as u64, padme(framed.len() as u64).max(256), "{file}");
        // Dosyada etiket yok (§10).
        assert!(!kaotik::format::starts_with_known_magic(&ct));
    }
}

#[test]
fn fresh_v12_file_opens_with_the_published_spec() {
    let data: Vec<u8> = (0..CHUNK + 5000).map(|i| (i * 7) as u8).collect(); // iki kayıt
    let mut ct = Vec::new();
    kaotik::encrypt_kaotik(&data[..], &mut ct, PASSWORD).unwrap();
    let (got, _) = parse_frames(&open_v12_by_spec(&ct, PASSWORD));
    assert_eq!(got, data);
}

/// FORMAT.md §6c: `msg.batch` kütüphanenin doğrulayıcısı olmadan, belgedeki adımlarla doğrulanır.
/// ML-DSA imzası başka bir uygulamayla (RustCrypto `ml-dsa`) denetlenir.
#[test]
fn batch_signature_verifies_by_spec() {
    use sha2::Sha512;
    let file = std::fs::read(format!("{FX}/msg.batch")).unwrap();
    let (header, mut rest) = file.split_at(4792);
    let mut proofs = Vec::new();
    while !rest.is_empty() {
        let k = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
        proofs.push(&rest[4..4 + k]);
        rest = &rest[4 + k..];
    }
    let (root_msg, sig) = header.split_at(101);
    assert_eq!(root_msg[0], 1);
    let n = u32::from_be_bytes(root_msg[1..5].try_into().unwrap()) as usize;
    let (salt, root) = (&root_msg[5..37], &root_msg[37..]);
    assert_eq!((n, proofs.len()), (5, 5));

    let h = |parts: &[&[u8]]| -> Vec<u8> {
        let mut d = Sha512::new();
        parts.iter().for_each(|p| d.update(p));
        d.finalize().to_vec()
    };
    // Ağacın tamamı belgedeki kuralla: tek kalan düğüm aynen üst katmana geçer.
    let mut layer: Vec<Vec<u8>> = (0..n as u32)
        .map(|i| h(&[&[0], b"kaotik-batch-v1", salt, &i.to_be_bytes(), format!("kaotik batch fixture {i}").as_bytes()]))
        .collect();
    let mut k = 0u8;
    while layer.len() > 1 {
        k += 1;
        layer = layer
            .chunks(2)
            .enumerate()
            .map(|(j, c)| if c.len() == 2 { h(&[&[1], b"kaotik-batch-v1", salt, &[k], &(j as u32).to_be_bytes(), &c[0], &c[1]]) } else { c[0].clone() })
            .collect();
    }
    assert_eq!(layer[0], root);
    // Kanıt uzunlukları: n = 5'te 0–3'ün üç kardeşi var, 4'ün yalnızca bir (iki katmanda tek kalır).
    let lens: Vec<usize> = proofs.iter().map(|p| p.len()).collect();
    assert_eq!(lens, [196, 196, 196, 196, 68]);

    // İmza: ROOT_SUITE || |bağlam| || bağlam || kök_iletisi, ML-DSA bağlamı = bağlam.
    let ctx = b"fixture";
    let bound = [&b"KAOTIK-BATCH-v1/Ed25519+MLDSA87/SHA512-Merkle"[..], &[ctx.len() as u8], ctx, root_msg].concat();
    let ed = ed25519_dalek::SigningKey::from_bytes(&[0x11; 32]).verifying_key();
    assert!(ed.verify_strict(&bound, &ed25519_dalek::Signature::from_slice(&sig[..64]).unwrap()).is_ok());
    use ml_dsa::{ExpandedSigningKey, MlDsa87};
    let vk = ExpandedSigningKey::<MlDsa87>::from_seed(&[0x22u8; 32].into()).verifying_key();
    let ml = ml_dsa::Signature::<MlDsa87>::decode(sig[64..].try_into().unwrap()).unwrap();
    assert!(vk.verify_with_context(&bound, ctx, &ml));

    // Kütüphane de aynı dosyayı kabul eder; sıradan imza olarak kabul etmez.
    let key = [ed.to_bytes().as_slice(), &vk.encode()[..]].concat();
    let vk = kaotik::hybrid::HybridVerifyingKey::from_bytes(&key).unwrap();
    for (i, p) in proofs.iter().enumerate() {
        let m = format!("kaotik batch fixture {i}");
        assert!(kaotik::batchsig::verify(&vk, m.as_bytes(), ctx, header, p), "{i}");
        assert!(!kaotik::batchsig::verify(&vk, m.as_bytes(), b"fixturE", header, p));
    }
    assert!(!vk.verify(root_msg, ctx, sig));
}
