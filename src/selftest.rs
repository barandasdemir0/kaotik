//! Başlangıç öz testi (bilinen-cevap testleri, KAT). Derleyici hatası, bozuk ikili, yanlış
//! bağlanmış kütüphane ya da donanım arızası (ör. AES-NI / bellek bit hatası) şifrelemeyi sessizce
//! bozmadan **önce** yakalanır: herhangi bir test tutmazsa program hiçbir şey şifrelemez.
//!
//! Vektörler resmi kaynaklardandır (FIPS 180, NIST GCM, RFC 8439, XChaCha taslağı, RFC 7748,
//! RFC 5869, RFC 9106); kaotik katman ve Shamir için bu projenin sabit vektörleri kullanılır.
//! Kuantum sonrası algoritmalar için hem tutarlılık (üret → kullan → doğrula) hem de resmî
//! bilinen-cevap testi yapılır (ML-KEM-1024 ve ML-DSA-87 için NIST ACVP, HQC-256 için HQC KAT).
use crate::error::{Error, Result};
use sha2::{Digest, Sha256};

fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

fn check(name: &str, ok: bool) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::Crypto(format!("Self-test failed: {name}. Refusing to run (corrupted binary or hardware fault?)")))
    }
}

const RFC8439_PT: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

/// Tüm testleri çalıştırır (~birkaç ms). İlk başarısızlıkta hata döner.
pub fn run() -> Result<()> {
    // SHA-256 (FIPS 180-2 örneği)
    check(
        "SHA-256",
        Sha256::digest(b"abc")[..] == hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")[..],
    )?;

    // AES-256-GCM (GCM spesifikasyonu, test 14)
    {
        use aes_gcm::aead::{AeadInPlace, KeyInit};
        let c = aes_gcm::Aes256Gcm::new(&[0u8; 32].into());
        let mut buf = [0u8; 16];
        let tag = c
            .encrypt_in_place_detached(&[0u8; 12].into(), b"", &mut buf)
            .map_err(|_| Error::Crypto("Self-test failed: AES-256-GCM".into()))?;
        check(
            "AES-256-GCM",
            buf[..] == hex("cea7403d4d606b6e074ec5d3baf39d18")[..]
                && tag[..] == hex("d0d1c8a799996bf0265b98b5d48ab919")[..],
        )?;
        check("AES-256-GCM open", c.decrypt_in_place_detached(&[0u8; 12].into(), b"", &mut buf, &tag).is_ok() && buf == [0; 16])?;
    }

    // ChaCha20-Poly1305 (RFC 8439 §2.8.2) ve XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha A.3.1)
    {
        use chacha20poly1305::aead::{AeadInOut, KeyInit};
        let key: [u8; 32] = core::array::from_fn(|i| 0x80 + i as u8);
        let aad = hex("50515253c0c1c2c3c4c5c6c7");
        let mut buf = RFC8439_PT.to_vec();
        let nonce: [u8; 12] = hex("070000004041424344454647").try_into().expect("12");
        let tag = chacha20poly1305::ChaCha20Poly1305::new(&key.into())
            .encrypt_inout_detached(&nonce.into(), &aad, buf.as_mut_slice().into())
            .map_err(|_| Error::Crypto("Self-test failed: ChaCha20-Poly1305".into()))?;
        check(
            "ChaCha20-Poly1305",
            tag[..] == hex("1ae10b594f09e26a7e902ecbd0600691")[..] && buf[..4] == hex("d31a8d34")[..],
        )?;
        let mut buf = RFC8439_PT.to_vec();
        let xnonce: [u8; 24] = core::array::from_fn(|i| 0x40 + i as u8);
        let tag = chacha20poly1305::XChaCha20Poly1305::new(&key.into())
            .encrypt_inout_detached(&xnonce.into(), &aad, buf.as_mut_slice().into())
            .map_err(|_| Error::Crypto("Self-test failed: XChaCha20-Poly1305".into()))?;
        check(
            "XChaCha20-Poly1305",
            tag[..] == hex("c0875924c1c7987947deafd8780acf49")[..] && buf[..4] == hex("bd6d179d")[..],
        )?;
    }

    // X25519 (RFC 7748 §6.1)
    {
        let a: [u8; 32] = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a").try_into().expect("32");
        let b_pub: [u8; 32] = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f").try_into().expect("32");
        check(
            "X25519 public",
            x25519_dalek::x25519(a, x25519_dalek::X25519_BASEPOINT_BYTES)[..]
                == hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")[..],
        )?;
        check(
            "X25519 shared",
            x25519_dalek::x25519(a, b_pub)[..] == hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")[..],
        )?;
    }

    // HKDF-SHA256 (RFC 5869, test 1)
    {
        let hk = hkdf::Hkdf::<Sha256>::new(Some(&hex("000102030405060708090a0b0c")), &[0x0b; 22]);
        let mut okm = [0u8; 42];
        hk.expand(&hex("f0f1f2f3f4f5f6f7f8f9"), &mut okm).map_err(|_| Error::Crypto("Self-test failed: HKDF".into()))?;
        check(
            "HKDF-SHA256",
            okm[..] == hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")[..],
        )?;
    }

    // Argon2id (RFC 9106 §5.3)
    {
        use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
        let fail = || Error::Crypto("Self-test failed: Argon2id".into());
        let params = ParamsBuilder::new()
            .m_cost(32)
            .t_cost(3)
            .p_cost(4)
            .output_len(32)
            .data(AssociatedData::new(&[4u8; 12]).map_err(|_| fail())?)
            .build()
            .map_err(|_| fail())?;
        let a = Argon2::new_with_secret(&[3u8; 8], Algorithm::Argon2id, Version::V0x13, params).map_err(|_| fail())?;
        let mut out = [0u8; 32];
        let mut blocks = vec![argon2::Block::new(); 32];
        a.hash_password_into_with_memory(&[1u8; 32], &[2u8; 16], &mut out, &mut blocks).map_err(|_| fail())?;
        check("Argon2id", out[..] == hex("0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659")[..])?;
    }

    // Kaotik katmanlar (bu projenin sabit vektörü; bkz. chaotic::tests::GOLDEN) + geri alma.
    {
        let input = |n: usize| -> Vec<u8> { (0..n).map(|i| (i as u32).wrapping_mul(2654435761).rotate_left(7) as u8).collect() };
        let mut d = input(256);
        crate::chaotic::apply_chaotic_xor_layers(&mut d, b"kX9#vL2qT!m8Rz4$wP7n", &[7u8; 32])?;
        check(
            "chaotic layers",
            Sha256::digest(&d)[..] == hex("659cbb56b2df9e342985c46f745a03187badc275a00ad37cd91377ed68b6bdba")[..],
        )?;
        crate::chaotic::reverse_chaotic_xor_layers(&mut d, b"kX9#vL2qT!m8Rz4$wP7n", &[7u8; 32])?;
        check("chaotic layers reverse", d == input(256))?;
    }

    // Shamir: AES alanında 0x53 · 0xCA = 1 (FIPS 197 örneği) + böl/birleştir.
    {
        check("GF(2^8)", crate::shamir::gf_mul(0x53, 0xca) == 0x01 && crate::shamir::gf_mul(0x57, 0x83) == 0xc1)?;
        let secret = b"kaotik self-test";
        let s = crate::shamir::split(secret, 2, 3)?;
        let j = crate::shamir::combine(&[(s[2].0, &s[2].1[..]), (s[0].0, &s[0].1[..])])?;
        check("Shamir", &j[..] == secret)?;
    }

    // Kuantum sonrası: ML-KEM-1024 + X25519 hibrit (tutarlılık), ML-DSA-87 + Ed25519 imza.
    {
        let sk = crate::hybrid::HybridKemSecretKey::from_master_seed(&[0x42; 32]);
        let (ct, ss) = sk.public_key().encapsulate()?;
        check("hybrid KEM", sk.decapsulate(&ct)?[..] == ss[..])?;
        // Gizli kapsül (Elligator 2 + Kemeleon): aynı ortak sır, standart ML-KEM ile açılır.
        let (sct, sss) = sk.public_key().encapsulate_stealth()?;
        check("stealth KEM (Elligator 2 + Kemeleon)", sk.decapsulate_stealth(&sct)?[..] == sss[..])?;
        let mut bad = ct.clone();
        bad[100] ^= 1;
        check("hybrid KEM implicit rejection", sk.decapsulate(&bad).map(|s| s[..] != ss[..]).unwrap_or(true))?;
        let sig_key = crate::hybrid::HybridSigningKey::generate()?;
        let sig = sig_key.sign(b"self-test", b"kaotik")?;
        let vk = sig_key.verifying_key();
        check("hybrid signature", vk.verify(b"self-test", b"kaotik", &sig) && !vk.verify(b"self-tesT", b"kaotik", &sig))?;
    }

    // Kuantum sonrası ilkellerin resmî bilinen-cevapları (NIST ACVP / HQC KAT #0; tam kümeler
    // tests/kat.rs içinde). Büyük çıktılar SHA-256 özetiyle karşılaştırılır.
    {
        use ml_kem::KeyExport;
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&hex("7c8871d318c2c067887104c7e51c86d10f91ce1ebbfdc1c05584468e878d1114"));
        seed[32..].copy_from_slice(&hex("ef0634e59c78932b723a17fd4053a08b61ceaa9abef3b2b16e0d4babee33a2a0"));
        let dk = ml_kem::DecapsulationKey::<ml_kem::MlKem1024>::from_seed(seed.into());
        check(
            "ML-KEM-1024 keygen (ACVP)",
            Sha256::digest(dk.encapsulation_key().to_bytes())[..]
                == hex("0dd1df69dfe2385da4c63d10126fac981f52e36658bdc95e1c718c6a34294fc7")[..],
        )?;

        let xi: [u8; 32] = hex("8998d24ac3c5bc14f7a882db264ad148bda19ca0245b5ff3619c23886eaae8e8").try_into().expect("32");
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&xi.into());
        check(
            "ML-DSA-87 keygen (ACVP)",
            Sha256::digest(sk.expanded_key().verifying_key().encode())[..]
                == hex("50fd0cb1bdcec5db75098c5acfd140cd0cf09ebae89b761fab699e549b81f8ef")[..],
        )?;

        let seed: [u8; 32] = hex("cefc0d60050e04c3171859e54ba888d2f670e22ebe926b0b307a65264fbc08f8").try_into().expect("32");
        let m = hex("3deca12f8963918f537c67f2571fffde4bb80684d826860c7515ce86e35571f5");
        let salt: [u8; 16] = hex("fff32ba9c40be67657b1f25319c6e2af").try_into().expect("16");
        let (ek, dk) = hqc_kem::hqc256::generate_key_deterministic(&seed);
        let (ct, ss) = ek.encapsulate_deterministic(&m, &salt).map_err(|_| Error::Crypto("HQC".into()))?;
        let mut h = Sha256::new();
        h.update(ek.as_ref());
        h.update(ct.as_ref());
        h.update(ss.as_ref());
        check(
            "HQC-256 (official KAT)",
            h.finalize()[..] == hex("1dd7c28d15aee6d14fe8800615a3aacd7f33187d9f30e9d97a36dee2637028fd")[..]
                && dk.decapsulate(&ct).as_ref() == ss.as_ref(),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn self_test_passes() {
        super::run().unwrap();
    }
}
