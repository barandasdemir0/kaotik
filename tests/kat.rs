//! Resmî bilinen-cevap (KAT) testleri: Kaotik'in kullandığı dört standart ilkel,
//! bağımlılık kütüphanelerinin kendi testlerine güvenmeden burada, yayımlanmış
//! vektörlere karşı tekrar sınanır.
//!
//! - ML-KEM-1024, ML-DSA-87, SLH-DSA-SHAKE-256s: NIST ACVP sunucusunun vektörleri
//!   (`tests/vectors/acvp.txt`, kaynak `usnistgov/ACVP-Server`).
//! - HQC-256: HQC ekibinin 100 resmî vektörünün tamamı (`vendor/hqc-kem/kat/hqc-5.rsp`).
//!
//! ML-KEM ve ML-DSA için ayrıca libcrux ile RustCrypto uygulamaları rastgele girdilerde
//! birbirine karşı sınanır (`differential`).
//!
//! Bir bağımlılık güncellemesi bayt düzeyinde tek bir sapma getirirse bu testler kırılır.
#![allow(deprecated)] // ACVP genişletilmiş anahtar biçimlerini kullanır; yalnızca testte.

use std::collections::HashMap;

type Rec = HashMap<String, Vec<u8>>;

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "tek uzunluklu hex");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// `[bölüm]` başlıklı, `alan = hex` satırlı, boş satırla ayrılmış kayıtlar.
fn sections(text: &str) -> HashMap<String, Vec<Rec>> {
    let mut out: HashMap<String, Vec<Rec>> = HashMap::new();
    let mut sec = String::new();
    let mut cur = Rec::new();
    for line in text.lines().chain(std::iter::once("")) {
        let line = line.trim();
        if line.starts_with('#') {
            continue;
        }
        if line.is_empty() {
            if !cur.is_empty() {
                out.entry(sec.clone()).or_default().push(std::mem::take(&mut cur));
            }
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            sec = name.to_string();
            continue;
        }
        let (k, v) = line.split_once(" =").expect("alan = değer");
        cur.insert(k.to_string(), hex(v.trim()));
    }
    out
}

fn acvp() -> HashMap<String, Vec<Rec>> {
    sections(include_str!("vectors/acvp.txt"))
}

fn get<'a>(s: &'a HashMap<String, Vec<Rec>>, name: &str, min: usize) -> &'a [Rec] {
    let v = s.get(name).unwrap_or_else(|| panic!("bölüm yok: {name}"));
    assert!(v.len() >= min, "{name}: {} kayıt, en az {min} bekleniyordu", v.len());
    v
}

fn passed(r: &Rec) -> bool {
    match r["testPassed"].as_slice() {
        [0x00] => false,
        [0x01] => true,
        x => panic!("testPassed: {x:?}"),
    }
}

/// ML-KEM-1024: Kaotik'in kullandığı libcrux uygulaması.
mod mlkem {
    use super::*;
    use libcrux_ml_kem::mlkem1024 as k;

    #[test]
    fn keygen() {
        let s = acvp();
        for (i, r) in get(&s, "mlkem1024-keygen", 5).iter().enumerate() {
            let mut seed = [0u8; 64];
            seed[..32].copy_from_slice(&r["d"]);
            seed[32..].copy_from_slice(&r["z"]);
            let kp = k::generate_key_pair(seed);
            assert_eq!(&kp.public_key().as_slice()[..], &r["ek"][..], "ek #{i}");
            assert_eq!(&kp.private_key().as_slice()[..], &r["dk"][..], "dk #{i}");
        }
    }

    #[test]
    fn encaps() {
        let s = acvp();
        for (i, r) in get(&s, "mlkem1024-encap", 8).iter().enumerate() {
            let ek = k::MlKem1024PublicKey::try_from(&r["ek"][..]).expect("ek");
            assert!(k::validate_public_key(&ek));
            let (c, key) = k::encapsulate(&ek, r["m"][..].try_into().expect("m"));
            assert_eq!(&c.as_slice()[..], &r["c"][..], "c #{i}");
            assert_eq!(&key[..], &r["k"][..], "k #{i}");
        }
    }

    /// Geçerli ve bozuk şifreli metinler; bozuklarda örtük reddin (J(z‖c)) tam değeri.
    #[test]
    fn decaps() {
        let s = acvp();
        for (i, r) in get(&s, "mlkem1024-decap", 10).iter().enumerate() {
            let dk = k::MlKem1024PrivateKey::try_from(&r["dk"][..]).expect("dk");
            let c = k::MlKem1024Ciphertext::try_from(&r["c"][..]).expect("c");
            assert_eq!(&k::decapsulate(&dk, &c)[..], &r["k"][..], "k #{i}");
        }
    }

    /// FIPS 203 §7.2 modül denetimi: katsayısı q'yu aşan anahtar reddedilmeli.
    #[test]
    fn encapsulation_key_check() {
        let s = acvp();
        let recs = get(&s, "mlkem1024-ekcheck", 2);
        assert!(recs.iter().any(passed) && recs.iter().any(|r| !passed(r)));
        for (i, r) in recs.iter().enumerate() {
            let ok = k::MlKem1024PublicKey::try_from(&r["ek"][..]).is_ok_and(|ek| k::validate_public_key(&ek));
            assert_eq!(ok, passed(r), "ek check #{i}");
        }
    }
}

/// ML-DSA-87: Kaotik'in kullandığı libcrux uygulaması.
mod mldsa {
    use super::*;
    use libcrux_ml_dsa::ml_dsa_87 as d;

    #[test]
    fn keygen() {
        let s = acvp();
        for (i, r) in get(&s, "mldsa87-keygen", 4).iter().enumerate() {
            let kp = d::generate_key_pair(r["seed"][..].try_into().expect("seed"));
            assert_eq!(kp.verification_key.as_slice(), &r["pk"][..], "pk #{i}");
            assert_eq!(kp.signing_key.as_slice(), &r["sk"][..], "sk #{i}");
        }
    }

    /// Belirlenimci varyant (rnd = 0^32), harici saf arayüz, bağlamlı.
    #[test]
    fn sign_deterministic() {
        let s = acvp();
        for (i, r) in get(&s, "mldsa87-sign", 4).iter().enumerate() {
            let sk = d::MLDSA87SigningKey::new(r["sk"][..].try_into().expect("sk"));
            let sig = d::sign(&sk, &r["message"], &r["context"], [0u8; 32]).expect("sign");
            assert_eq!(sig.as_slice(), &r["signature"][..], "sig #{i}");
        }
    }

    /// Değiştirilmiş z, ipucu, taahhüt ve mesaj reddedilmeli; geçerliler kabul edilmeli.
    #[test]
    fn verify() {
        let s = acvp();
        let recs = get(&s, "mldsa87-verify", 10);
        assert!(recs.iter().any(passed) && recs.iter().any(|r| !passed(r)));
        for (i, r) in recs.iter().enumerate() {
            let vk = d::MLDSA87VerificationKey::new(r["pk"][..].try_into().expect("pk"));
            let ok = <[u8; d::MLDSA87Signature::len()]>::try_from(&r["signature"][..])
                .is_ok_and(|b| d::verify(&vk, &r["message"], &r["context"], &d::MLDSA87Signature::new(b)).is_ok());
            assert_eq!(ok, passed(r), "verify #{i}");
        }
    }
}

/// Farklı ekiplerin iki uygulaması (libcrux ve RustCrypto) rastgele girdilerde bayt bayt aynı
/// sonucu vermeli: anahtar üretimi, kapsülleme, (bozuk metinde örtük ret dahil) açma ve imza.
mod differential {
    use libcrux_ml_dsa::ml_dsa_87 as d;
    use libcrux_ml_kem::mlkem1024 as k;
    use ml_kem::{Decapsulate, ExpandedKeyEncoding, KeyExport, MlKem1024, TryKeyInit, array::Array};

    fn rnd<const N: usize>() -> [u8; N] {
        let mut b = [0u8; N];
        getrandom::getrandom(&mut b).expect("rng");
        b
    }

    #[test]
    fn mlkem_libcrux_matches_rustcrypto() {
        for _ in 0..64 {
            let seed = rnd::<64>();
            let lc = k::generate_key_pair(seed);
            let rc = ml_kem::DecapsulationKey::<MlKem1024>::from_seed(seed.into());
            assert_eq!(&lc.public_key().as_slice()[..], &rc.encapsulation_key().to_bytes()[..]);
            assert_eq!(&lc.private_key().as_slice()[..], &rc.to_expanded_bytes()[..]);

            let m = rnd::<32>();
            let (c, key) = k::encapsulate(lc.public_key(), m);
            let ek = ml_kem::EncapsulationKey::<MlKem1024>::new_from_slice(lc.public_key().as_slice()).unwrap();
            let (c2, key2) = ek.encapsulate_deterministic(&Array::from(m));
            assert_eq!((&c.as_slice()[..], &key[..]), (&c2[..], &key2[..]));

            let mut bad = *c.as_slice();
            bad[(m[0] as usize * 7) % bad.len()] ^= 1 << (m[1] % 8);
            for ct in [*c.as_slice(), bad] {
                let a = k::decapsulate(lc.private_key(), &k::MlKem1024Ciphertext::from(ct));
                let b = rc.decapsulate(&Array::try_from(&ct[..]).unwrap());
                assert_eq!(&a[..], &b[..]);
            }
        }
    }

    #[test]
    fn mldsa_libcrux_matches_rustcrypto() {
        use ml_dsa::{ExpandedSigningKey, MlDsa87};
        for i in 0..16u8 {
            let xi = rnd::<32>();
            let lc = d::generate_key_pair(xi);
            let rc = ExpandedSigningKey::<MlDsa87>::from_seed(&xi.into());
            assert_eq!(lc.verification_key.as_slice(), &rc.verifying_key().encode()[..]);
            assert_eq!(lc.signing_key.as_slice(), &rc.to_expanded()[..]);
            let msg = rnd::<97>();
            let ctx = vec![i; i as usize * 16];
            let a = d::sign(&lc.signing_key, &msg, &ctx, [0u8; 32]).unwrap();
            let b = rc.sign_deterministic(&msg, &ctx).unwrap();
            assert_eq!(a.as_slice(), &b.encode()[..]);
            assert!(rc.verifying_key().verify_with_context(&msg, &ctx, &b));
            assert!(d::verify(&lc.verification_key, &msg, &ctx, &a).is_ok());
        }
    }
}

mod slhdsa {
    use super::*;
    use slh_dsa::{Shake256s, SigningKey, VerifyingKey};

    #[test]
    fn keygen() {
        let s = acvp();
        for (i, r) in get(&s, "slhdsa-shake256s-keygen", 5).iter().enumerate() {
            let sk = SigningKey::<Shake256s>::slh_keygen_internal(&r["skSeed"], &r["skPrf"], &r["pkSeed"]);
            let vk: &VerifyingKey<Shake256s> = sk.as_ref();
            assert_eq!(&vk.to_bytes()[..], &r["pk"][..], "pk #{i}");
        }
    }

    #[test]
    fn sign_deterministic_and_verify() {
        let s = acvp();
        for (i, r) in get(&s, "slhdsa-shake256s-sign", 2).iter().enumerate() {
            let sk = SigningKey::<Shake256s>::try_from(&r["sk"][..]).expect("sk");
            let sig = sk.try_sign_with_context(&r["message"], &r["context"], None).expect("sign");
            assert_eq!(&sig.to_bytes()[..], &r["signature"][..], "sig #{i}");
            let vk: &VerifyingKey<Shake256s> = sk.as_ref();
            assert!(vk.try_verify_with_context(&r["message"], &r["context"], &sig).is_ok());
            let mut bad = r["message"].clone();
            bad.push(0);
            assert!(vk.try_verify_with_context(&bad, &r["context"], &sig).is_err(), "bozuk mesaj #{i}");
        }
    }
}

mod hqc {
    use super::*;
    use hqc_kem::hqc256;
    use sha3::Shake256;
    use sha3::digest::{ExtendableOutput, Update, XofReader};

    /// Resmî HQC KAT üreteci: SHAKE256(seed ‖ 0x00) akışı. Anahtar üretimi 32 bayt
    /// tohum, kapsülleme önce 32 bayt m, sonra 16 bayt tuz okur.
    #[test]
    fn all_official_vectors() {
        let text = include_str!("../vendor/hqc-kem/kat/hqc-5.rsp");
        let mut n = 0;
        let mut cur = Rec::new();
        for line in text.lines().chain(std::iter::once("")) {
            if let Some((k, v)) = line.trim().split_once(" = ") {
                if k != "count" {
                    cur.insert(k.to_string(), hex(v));
                }
                continue;
            }
            if !cur.contains_key("ss") {
                continue;
            }
            let r = std::mem::take(&mut cur);
            let mut x = Shake256::default();
            x.update(&r["seed"]);
            x.update(&[0x00]);
            let mut rd = x.finalize_xof();
            let (mut seed, mut m, mut salt) = ([0u8; 32], [0u8; 32], [0u8; 16]);
            rd.read(&mut seed);
            rd.read(&mut m);
            rd.read(&mut salt);
            let (ek, dk) = hqc256::generate_key_deterministic(&seed);
            assert_eq!(ek.as_ref(), &r["pk"][..], "pk #{n}");
            assert_eq!(dk.as_ref(), &r["sk"][..], "sk #{n}");
            let (ct, ss) = ek.encapsulate_deterministic(&m, &salt).expect("encaps");
            assert_eq!(ct.as_ref(), &r["ct"][..], "ct #{n}");
            assert_eq!(ss.as_ref(), &r["ss"][..], "ss #{n}");
            assert_eq!(dk.decapsulate(&ct).as_ref(), &r["ss"][..], "decaps #{n}");
            let mut bad = r["ct"].clone();
            bad[0] ^= 1;
            let bad = hqc256::Ciphertext::try_from(&bad[..]).expect("ct");
            assert_ne!(dk.decapsulate(&bad).as_ref(), &r["ss"][..], "bozuk ct #{n}");
            n += 1;
        }
        assert_eq!(n, 100, "100 resmî vektörün tamamı");
    }
}
