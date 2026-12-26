//! CLI ek katmanları (chaff, dead-man, stego ve resim çözücü, entropy-poison, polymorphic, canary, PDN1), inkâr
//! edilebilir dosya ve parolalı akışlar: geçerli çıktı bozulur; doğrulanan katman ya özgün içeriği
//! verir ya hata döner, hiçbiri panik yaratmaz.
//!
//! Her deneme Argon2id çalıştırır (~10/sn). Uzun koşuda çalışma kopyasında `fuzz/fast_kdf.sh`
//! çağrılır; üretim kodunda zayıf bir yol yoktur.
#![no_main]
mod common;
#[path = "../../src/cli_ext.rs"]
#[allow(dead_code)]
mod cli_ext;
#[path = "../../src/stego_image.rs"]
#[allow(dead_code)]
mod stego_image;
use common::{mutate, Src, PW, PW2};
use libfuzzer_sys::fuzz_target;
use std::io::Cursor;
use std::sync::OnceLock;

const MSG: &[u8] = b"kaotik fuzz: ek katman icerigi, biraz uzunca olsun diye devam ediyor";

fn bases() -> &'static [Vec<u8>] {
    static B: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    B.get_or_init(|| {
        let mut den = Vec::new();
        kaotik::encrypt_deniable(MSG, MSG.len() as u64, PW, Some((&b"gizli"[..], 5, PW2)), 0, &mut den).unwrap();
        let (mut v12, mut v11, mut aes) = (Vec::new(), Vec::new(), Vec::new());
        kaotik::encrypt_kaotik(MSG, &mut v12, PW).unwrap();
        kaotik::encrypt_kaotik_labeled(MSG, &mut v11, PW, kaotik::frame::FrameOptions { pad: true, ..Default::default() }).unwrap();
        kaotik::encrypt_aes(MSG, &mut aes, PW).unwrap();
        let mut pdn = b"PDN1".to_vec();
        pdn.extend_from_slice(&(v11.len() as u32).to_le_bytes());
        pdn.extend_from_slice(&(v12.len() as u32).to_le_bytes());
        pdn.extend_from_slice(&v11);
        pdn.extend_from_slice(&v12);
        vec![
            cli_ext::chaff_pack(&MSG.repeat(12), PW, 5).unwrap(),
            cli_ext::deadman_wrap(MSG, 1, Some(PW)).unwrap(),
            cli_ext::stego_embed(&[0x55; 4000], MSG, PW).unwrap(),
            cli_ext::entropy_poison_wrap(MSG, PW).unwrap(),
            cli_ext::polymorphic_wrap(MSG, PW).unwrap(),
            cli_ext::quantum_canary_wrap(MSG, PW).unwrap(),
            pdn,
            den,
            v12,
            v11,
            aes,
            cli_ext::stego_embed(include_bytes!("../../tests/vectors/stego/pil_rgb8.png"), MSG, PW).unwrap(),
        ]
    })
}

fuzz_target!(|data: &[u8]| {
    let mut s = Src(data);
    let c = s.u8();
    let sel = usize::from(c & 0x7f) % bases().len();
    // Üst bit: geçerli dosyayı boz; değilse aynı etiketle başlayan serbest veri.
    let good = &bases()[sel];
    let bad = if c & 0x80 != 0 { mutate(good, &mut s) } else { [&good[..good.len().min(5)], s.0].concat() };
    let same = bad == *good;
    let chaff = MSG.repeat(12);
    // (sonuç, beklenen içerik, içerik doğrulanıyor mu)
    let (r, want, auth): (Result<Vec<u8>, String>, &[u8], bool) = match sel {
        // CHFF1/2, ENP1 ve QCN1 eski biçimlerdir: etiketi değiştirilen dosya onlara düşebilir.
        0 => (cli_ext::chaff_unpack(&bad, PW), &chaff, bad.get(..5) == Some(b"CHFF3")),
        1 => (cli_ext::deadman_unwrap(&bad, Some(PW)), MSG, false),
        2 => (cli_ext::stego_extract(&bad, PW), MSG, false),
        3 => (cli_ext::entropy_poison_unwrap(&bad, PW), MSG, bad.get(..4) == Some(b"ENP2")),
        4 => (cli_ext::polymorphic_unwrap(&bad, PW), MSG, true),
        5 => (cli_ext::quantum_canary_unwrap(&bad, PW), MSG, true),
        6 => (cli_ext::plausible_open(&bad, PW), MSG, true),
        11 => (cli_ext::stego_extract(&bad, PW), MSG, false),
        n => {
            let mut out = Vec::new();
            let r = match n {
                7 => kaotik::decrypt_kaotik_seekable(Cursor::new(&bad), &mut out, PW).map(|_| ()),
                10 => kaotik::decrypt_aes(&bad[..], &mut out, PW),
                _ => kaotik::decrypt_kaotik(&bad[..], &mut out, PW),
            };
            let _ = kaotik::verify_file(&bad[..]);
            (r.map(|()| out).map_err(|e| e.to_string()), MSG, true)
        }
    };
    if same {
        assert_eq!(r.as_deref(), Ok(want));
    } else if let (Ok(p), true) = (&r, auth) {
        assert_eq!(p, want, "bozuk katman farklı içerik verdi (seçim {sel})");
    }
    // Resim çözücü: açılan her resim kendi çıktımızdan aynı örneklerle yeniden açılır.
    if let Ok(Some(img)) = stego_image::open(&bad) {
        let before: Vec<u8> = (0..img.samples()).map(|i| img.value(i)).collect();
        let again = stego_image::open(&img.encode()).expect("own output opens").expect("still an image");
        assert!(before.iter().enumerate().all(|(i, &v)| again.value(i) == v));
    }
    let _ = cli_ext::generate_honey_decoy(&bad, PW, if c & 1 == 0 { "kaotik" } else { "aes" });
});
