//! Kaotik CLI: encrypt, decrypt, verify + advanced security modes.
use clap::{CommandFactory, Parser, Subcommand};
use kaotik::{
    decrypt_aes, decrypt_kyber, encrypt_aes, encrypt_kyber,
    verify_file,
};
use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::path::PathBuf;
use zeroize::{Zeroize, Zeroizing};

// Tanı iletileri stderr'e: stderr kapalı ya da doluysa std'nin `eprintln!`'i panik verir (ör. anahtar
// yazıldıktan sonra kart yazılmadan). Bu sürümler yazma hatasını yok sayar; sonuçlar etkilenmez.
macro_rules! eprintln {
    () => {{
        let _ = std::io::Write::write_all(&mut std::io::stderr(), b"\n");
    }};
    ($($t:tt)*) => {{
        let _ = std::io::Write::write_fmt(&mut std::io::stderr(), format_args!("{}\n", format_args!($($t)*)));
    }};
}
macro_rules! eprint {
    ($($t:tt)*) => {{
        let _ = std::io::Write::write_fmt(&mut std::io::stderr(), format_args!($($t)*));
    }};
}
/// Sonuçlar stdout'a: std'nin `println!`'i yazma hatasında (disk dolu, kapanan boru) panik verir. Hata
/// burada saklanır, komut işini bitirir ve `main` onu olağan bir hata olarak bildirir (çıkış kodu 1).
static STDOUT_ERROR: std::sync::OnceLock<io::Error> = std::sync::OnceLock::new();

fn stdout_write(args: std::fmt::Arguments) {
    if STDOUT_ERROR.get().is_none() {
        if let Err(e) = io::stdout().write_fmt(args) {
            let _ = STDOUT_ERROR.set(e);
        }
    }
}
macro_rules! println {
    () => { crate::stdout_write(format_args!("\n")) };
    ($($t:tt)*) => { crate::stdout_write(format_args!("{}\n", format_args!($($t)*))) };
}
macro_rules! print {
    ($($t:tt)*) => { crate::stdout_write(format_args!($($t)*)) };
}

mod cli_ext;

const PASSWORD_ENV: &str = "KAOTIK_PASSWORD";

/// Gizli anahtar için: yalnızca yeni dosya (mevcut anahtarın üzerine yazılmaz), 0600.
fn create_new_private(path: &str) -> io::Result<File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

/// Dosyanın **adını** da diske indirir: `fsync(dosya)` yalnızca içeriği garanti eder, elektrik
/// kesilirse yeni ya da yeniden adlandırılmış dosya klasörde görünmeyebilir. Bazı dosya sistemleri
/// klasör `fsync`'ini desteklemez; veri tam olduğundan bu hata sayılmaz.
fn sync_parent(path: &std::path::Path) {
    #[cfg(unix)]
    {
        let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
        let _ = File::open(dir).and_then(|d| d.sync_all());
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Yeni gizli dosya (0600).
fn write_new_private(path: &str, data: &[u8]) -> io::Result<()> {
    write_new(path, data, create_new_private(path))
}

/// Yeni açık dosya: kart, imza açık anahtarı, sertifika (olağan izinlerle).
fn write_new_public(path: &str, data: &[u8]) -> io::Result<()> {
    write_new(path, data, std::fs::OpenOptions::new().write(true).create_new(true).open(path))
}

/// Yeni dosya yazılır ve diske indirilir (`fsync`). Yazma yarıda kalırsa (disk dolu) bu çağrının
/// oluşturduğu yarım dosya silinir: boş ya da kesik bir anahtar ya da kart kalmaz.
fn write_new(path: &str, data: &[u8], opened: io::Result<File>) -> io::Result<()> {
    let mut f = opened.map_err(|e| match e.kind() {
        io::ErrorKind::AlreadyExists => io::Error::new(e.kind(), format!("{path} already exists; refusing to overwrite")),
        _ => e,
    })?;
    let res = f.write_all(data).and_then(|()| f.sync_all());
    if res.is_err() {
        drop(f);
        let _ = std::fs::remove_file(path);
    } else {
        sync_parent(std::path::Path::new(path));
    }
    res
}

/// `encrypt --mode kyber --key-out`: yeni gizli anahtar dosyası. Var olan dosyanın üzerine yazılmaz
/// (o anahtarla şifrelenmiş dosyalar bir daha açılamazdı); şifreleme başarısız olursa silinir.
struct NewKeyFile {
    path: String,
    keep: bool,
    slot: Option<usize>,
}

impl NewKeyFile {
    fn create(path: Option<String>, output: &str) -> kaotik::Result<(Self, File)> {
        let path = path.ok_or_else(|| kaotik::Error::Format("Kyber requires --key-out".into()))?;
        let f = create_new_private(&path).map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => {
                kaotik::Error::Format(format!("{path} already exists; refusing to overwrite a key"))
            }
            _ => e.into(),
        })?;
        let slot = cleanup::register(std::path::Path::new(&path));
        let guard = Self { path, keep: false, slot };
        // Dosya az önce oluşturuldu: çıktı da oraya çözülüyorsa ikisi aynı dosyadır.
        if same_file(output, &guard.path) {
            return Err(kaotik::Error::Format("--key-out and --output must be different files".into()));
        }
        Ok((guard, f))
    }
}

impl NewKeyFile {
    /// Çıktı yerine konmadan hemen önce çağrılır: bundan sonra gelen sinyal, şifreli dosyası diskte
    /// kalmış bir anahtarı silmesin (dosya açılamaz olurdu). Hata yolunda `Drop` yine siler.
    fn disarm(&mut self) {
        cleanup::release(self.slot.take());
    }
}

impl Drop for NewKeyFile {
    fn drop(&mut self) {
        if !self.keep {
            let _ = std::fs::remove_file(&self.path);
        }
        cleanup::release(self.slot);
    }
}

/// `data`'yı hedefe atomik yazar (0600 geçici dosya + fsync + rename): disk dolarsa ya da süreç
/// ölürse hedefin eski içeriği olduğu gibi kalır (`-o` girdinin kendisi olabilir).
fn write_atomic(path: &str, data: &[u8]) -> kaotik::Result<()> {
    let (guard, f) = AtomicOutput::create(path)?;
    let mut w = io::BufWriter::new(f);
    w.write_all(data)?;
    Ok(guard.commit(w)?)
}

/// stdout satır tamponludur ve süreç kapanırken oluşan yazma hatası görünmez: `flush` şarttır.
fn write_stdout(data: &[u8]) -> kaotik::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(data)?;
    Ok(out.flush()?)
}

/// Süreç kesilince (Unix'te sonlandıran sinyaller, Windows'ta Ctrl+C / konsol kapatma) silinecek
/// geçici dosyalar: içlerinde yarım düz metin olabilir. SIGKILL ve elektrik kesintisi bunun dışındadır.
mod cleanup {
    use std::ptr::null_mut;
    use std::sync::atomic::{AtomicPtr, Ordering::SeqCst};

    #[cfg(unix)]
    type Ch = libc::c_char;
    #[cfg(windows)]
    type Ch = u16;
    #[cfg(not(any(unix, windows)))]
    type Ch = u8;

    /// Aynı anda en çok bu kadar geçici dosya izlenir (CLI'da en çok ikisi açıktır).
    static SLOTS: [AtomicPtr<Ch>; 8] = [const { AtomicPtr::new(null_mut()) }; 8];

    /// NUL ile biten, hiç serbest bırakılmayan yol (işleyici onu her an okuyabilir).
    fn leak_path(p: &std::path::Path) -> Option<*mut Ch> {
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            Some(std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?.into_raw())
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            let w: Vec<u16> = p.as_os_str().encode_wide().chain([0]).collect();
            if w[..w.len() - 1].contains(&0) {
                return None;
            }
            Some(Box::leak(w.into_boxed_slice()).as_mut_ptr())
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = p;
            None
        }
    }

    /// Yolu kaydeder. Dizge bilerek geri verilmez: işleyici onu başka bir iş parçacığında okuyor
    /// olabilir (süreç başına birkaç kısa yol).
    pub fn register(p: &std::path::Path) -> Option<usize> {
        let raw = leak_path(p)?;
        SLOTS.iter().position(|s| s.compare_exchange(null_mut(), raw, SeqCst, SeqCst).is_ok())
    }

    pub fn release(slot: Option<usize>) {
        if let Some(i) = slot {
            SLOTS[i].store(null_mut(), SeqCst);
        }
    }

    /// Kayıtlı her yolu siler. Yalnızca async-signal-safe çağrı (`unlink` / `DeleteFileW`).
    fn remove_all() {
        for s in &SLOTS {
            let p = s.load(SeqCst);
            if !p.is_null() {
                // SAFETY: `p` hiç serbest bırakılmayan, NUL ile biten bir dizgedir.
                #[cfg(unix)]
                unsafe {
                    libc::unlink(p);
                }
                // SAFETY: aynı; Rust dosyaları FILE_SHARE_DELETE ile açar, açık dosya da silinir.
                #[cfg(windows)]
                unsafe {
                    windows_sys::Win32::Storage::FileSystem::DeleteFileW(p);
                }
            }
        }
    }

    /// Süreci sonlandıran (varsayılan eylemi "bitir" olan) sinyaller.
    #[cfg(unix)]
    fn signals() -> Vec<libc::c_int> {
        let mut v = vec![
            libc::SIGINT,
            libc::SIGTERM,
            libc::SIGHUP,
            libc::SIGQUIT,
            libc::SIGPIPE,
            libc::SIGXFSZ,
            libc::SIGXCPU,
            libc::SIGALRM,
            libc::SIGUSR1,
            libc::SIGUSR2,
            libc::SIGPROF,
            libc::SIGVTALRM,
            libc::SIGIO,
            libc::SIGSYS,
            libc::SIGTRAP,
        ];
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            v.push(libc::SIGPWR);
            v.extend(libc::SIGRTMIN()..=libc::SIGRTMAX());
        }
        v
    }

    #[cfg(unix)]
    extern "C" fn on_signal(sig: libc::c_int) {
        remove_all();
        // SAFETY: varsayılan eyleme dönüp aynı sinyalle sonlanır (çıkış durumu olağan kalır).
        unsafe {
            libc::signal(sig, libc::SIG_DFL);
            libc::raise(sig);
        }
    }

    #[cfg(unix)]
    pub fn install() {
        for sig in signals() {
            // SAFETY: önce mevcut eylem sorgulanır; yok sayılan sinyal (ör. `nohup`) hiç
            // değiştirilmez, böylece arada gelen sinyal süreci öldüremez. İşleyici yalnızca
            // async-signal-safe çağrılar yapar.
            unsafe {
                let mut old: libc::sigaction = std::mem::zeroed();
                if libc::sigaction(sig, std::ptr::null(), &mut old) != 0 || old.sa_sigaction == libc::SIG_IGN {
                    continue;
                }
                let mut act: libc::sigaction = std::mem::zeroed();
                act.sa_sigaction = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
                libc::sigemptyset(&mut act.sa_mask);
                libc::sigaction(sig, &act, std::ptr::null_mut());
            }
        }
    }

    /// Windows: ertelenmiş kapsamdayken Ctrl+C / Ctrl+Break yalnızca not edilir (pencere kapatma
    /// ertelenemez).
    #[cfg(windows)]
    static DEFERRING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    #[cfg(windows)]
    static PENDING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    #[cfg(windows)]
    pub fn install() {
        /// Konsol olayları (Ctrl+C, Ctrl+Break, pencere kapatma) ayrı bir iş parçacığında gelir.
        unsafe extern "system" fn on_ctrl(kind: u32) -> windows_sys::core::BOOL {
            use windows_sys::Win32::System::Console::{CTRL_BREAK_EVENT, CTRL_C_EVENT};
            if (kind == CTRL_C_EVENT || kind == CTRL_BREAK_EVENT) && DEFERRING.load(SeqCst) {
                PENDING.store(true, SeqCst);
                return 1; // işlendi: süreç kapsam bitince sonlanır
            }
            remove_all();
            0 // varsayılan işleyici süreci sonlandırır
        }
        // SAFETY: yalnızca bu sürecin konsol işleyici listesine ekler.
        unsafe {
            windows_sys::Win32::System::Console::SetConsoleCtrlHandler(Some(on_ctrl), 1);
        }
    }

    #[cfg(not(any(unix, windows)))]
    pub fn install() {}

    /// Kapsam boyunca bu iş parçacığına sonlandırıcı sinyal teslim edilmez; bitince bekleyen sinyal
    /// gelir. Klasör açılırken kullanılır: ara klasör işleyicinin silebileceği tek bir dosya değildir,
    /// yarıda kesilse içinde düz metin kalırdı. (CLI'da o sırada başka iş parçacığı yoktur.)
    pub struct Deferred {
        #[cfg(unix)]
        old: libc::sigset_t,
    }

    pub fn defer_signals() -> Deferred {
        #[cfg(unix)]
        // SAFETY: yerel sinyal kümeleri; yalnızca bu iş parçacığının maskesi değişir.
        unsafe {
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            for sig in signals() {
                libc::sigaddset(&mut set, sig);
            }
            let mut old: libc::sigset_t = std::mem::zeroed();
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, &mut old);
            Deferred { old }
        }
        #[cfg(windows)]
        DEFERRING.store(true, SeqCst);
        #[cfg(not(unix))]
        Deferred {}
    }

    impl Drop for Deferred {
        fn drop(&mut self) {
            #[cfg(unix)]
            // SAFETY: önceki maske geri yüklenir.
            unsafe {
                libc::pthread_sigmask(libc::SIG_SETMASK, &self.old, std::ptr::null_mut());
            }
            #[cfg(windows)]
            {
                DEFERRING.store(false, SeqCst);
                if PENDING.load(SeqCst) {
                    remove_all();
                    std::process::exit(0xC000_013Au32 as i32); // STATUS_CONTROL_C_EXIT
                }
            }
        }
    }
}

#[derive(Parser)]
#[command(name = "kaotik")]
#[command(version)]
#[command(about = "Kaotik Şifreleme - platform-independent encryption (kaotik, aes, kyber)")]
struct Cli {
    /// Parolayı dosyadan oku (KAOTIK_PASSWORD yerine; sondaki satır sonu atılır). Ortamda ve
    /// süreç listesinde iz bırakmaz; örn. `--password-file <(pass show kaotik)` ya da bir FIFO.
    #[arg(long, global = true, value_name = "DOSYA")]
    password_file: Option<String>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Şifrele: --input, --output, --password (veya --password-file / KAOTIK_PASSWORD), --mode kaotik|aes|kyber
    Encrypt {
        /// Girdi dosyası ya da klasör (`-`: standart girdi).
        #[arg(short, long)]
        input: String,
        /// Çıktı dosyası (`-`: standart çıktı).
        #[arg(short, long)]
        output: String,
        /// Parola (önerilmez: işlem listesinde görünür). --password-file ya da KAOTIK_PASSWORD verilmişse o kullanılır.
        #[arg(short, long)]
        password: Option<String>,
        /// kaotik (varsayılan, v12), aes (AES-256-GCM akışı, v8) ya da kyber (eski, hibrit olmayan Kyber-768).
        #[arg(short, long, default_value = "kaotik")]
        mode: String,
        /// kyber modu: üretilen anahtarın yazılacağı dosya (yeni dosya, 0600).
        #[arg(long)]
        key_out: Option<String>,
        /// Parolaya katılan konum bağlamı (ör. "41.0082,28.9784"); çözerken de aynısı verilmelidir. Doğrulanmaz; gizli değilse güç katmaz.
        #[arg(long)]
        gps: Option<String>,
        /// Parolaya katılan zaman dilimi bağlamı (ör. "night-03"); çözerken de aynısı verilmelidir. Doğrulanmaz; gizli değilse güç katmaz.
        #[arg(long)]
        time_slot: Option<String>,
        /// Parola bağlamına önceki şifreli dosyanın özetini kat (yerel geçmiş dosyası); kriptografik koruma sağlamaz.
        #[arg(long)]
        mutating: bool,
        /// Dead-man zarfı: bu Unix saniyesinden sonra açılmaz (sistem saatine bağlı; kriptografik kilit değildir).
        #[arg(long)]
        not_after_unix: Option<u64>,
        /// Dead-man zarfının süresi dolduktan sonra açılmasını sağlayan acil durum anahtarı (--not-after-unix ile).
        #[arg(long)]
        emergency_key: Option<String>,
        /// Ek maskeleme katmanı (ENP2); çözerken de verilmelidir. Dosya belleğe alınır.
        #[arg(long)]
        entropy_poison: bool,
        /// Açık başlık izi bırakmayan ek sarma katmanı; çözerken de verilmelidir. Dosya belleğe alınır.
        #[arg(long)]
        polymorphic: bool,
        /// Bozulmayı / başlık silinmesini yakalayan kanarya katmanı (QCN2); çözerken de verilmelidir.
        #[arg(long)]
        quantum_canary: bool,
        /// Gönderen olarak imzala (yalnızca kaotik mod; <ad>.sigkey). İmza şifrenin içindedir.
        #[arg(long)]
        sign_with: Option<String>,
        /// Bozulmaya karşı onarım verisi de yaz (<çıktı>.krep; yüzde, ör. 5). `kaotik repair-fix` ile onarılır.
        #[arg(long)]
        repair: Option<u8>,
        /// Boyut sınıfı: `pow2` (sonraki ikinin kuvveti, en az 64 KiB) ya da sabit boyut (ör. 16M):
        /// aynı sınıftaki dosyalar aynı boyda görünür. PADMÉ'nin (~%12) yerine geçer.
        #[arg(long)]
        size_class: Option<String>,
        /// Güçlü Argon2id profili (kaotik mod): 2 GiB bellek (RFC 9106 birinci öneri), her parola
        /// tahmini 32 kat pahalı. Dosyada iz bırakmaz: çözerken de `--strong-kdf` verilmelidir.
        #[arg(long)]
        strong_kdf: bool,
    },
    /// Çöz: --input, --output, --password, --mode; kyber için --key-file
    Decrypt {
        /// Dosya `encrypt --strong-kdf` ile yazıldıysa (2 GiB Argon2id). Profil dosyada yazmaz.
        #[arg(long)]
        strong_kdf: bool,
        /// Şifreli dosya (`-`: standart girdi).
        #[arg(short, long)]
        input: String,
        /// Çözülmüş çıktı (`-`: standart çıktı).
        #[arg(short, long)]
        output: String,
        /// Parola (önerilmez: işlem listesinde görünür). --password-file ya da KAOTIK_PASSWORD verilmişse o kullanılır.
        #[arg(short, long)]
        password: Option<String>,
        /// Şifrelemede kullanılan mod: kaotik (varsayılan), aes ya da kyber.
        #[arg(short, long, default_value = "kaotik")]
        mode: String,
        /// kyber modu: şifrelemede --key-out ile yazılan anahtar dosyası.
        #[arg(long)]
        key_file: Option<String>,
        /// Şifrelemede verilen konum bağlamı (aynısı).
        #[arg(long)]
        gps: Option<String>,
        /// Şifrelemede verilen zaman dilimi bağlamı (aynısı).
        #[arg(long)]
        time_slot: Option<String>,
        /// Dosya --mutating ile yazıldıysa (tohum yerel geçmişten bulunur).
        #[arg(long)]
        mutating: bool,
        /// Yanlış parolada hata yerine sahte ama anlamlı görünen çıktı yaz (tuzak).
        #[arg(long)]
        honey: bool,
        /// Süresi dolmuş dead-man zarfını açan acil durum anahtarı.
        #[arg(long)]
        emergency_key: Option<String>,
        /// Dosya --entropy-poison ile yazıldıysa.
        #[arg(long)]
        entropy_poison: bool,
        /// Dosya --polymorphic ile yazıldıysa.
        #[arg(long)]
        polymorphic: bool,
        /// Dosya --quantum-canary ile yazıldıysa (katman yoksa hata).
        #[arg(long)]
        quantum_canary: bool,
        /// Yalnızca bu göndericinin (<ad>.sigpub) geçerli imzasını taşıyan dosyayı kabul et (kaotik mod).
        #[arg(long)]
        from: Option<String>,
    },
    /// Dosya yapısını doğrula (header + format); parola gerekmez.
    Verify {
        /// Denetlenecek dosya (yalnızca etiketli biçimler; yapı denetlenir, içerik doğrulanmaz).
        #[arg(short, long)]
        input: String,
    },
    /// Chaffing: gerçek payload etrafına sahte paketler ekler.
    ChaffPack {
        /// Girdi dosyası.
        #[arg(short, long)]
        input: String,
        /// Çıktı dosyası.
        #[arg(short, long)]
        output: String,
        /// Parola (önerilmez: işlem listesinde görünür). --password-file ya da KAOTIK_PASSWORD verilmişse o kullanılır.
        #[arg(short, long)]
        password: Option<String>,
        /// Eklenecek sahte paket sayısı.
        #[arg(long, default_value_t = 64)]
        fake_packets: u32,
    },
    /// Winnowing: chaff paketlerden gerçek yükü çıkarır (CHFF1/2/3).
    ChaffUnpack {
        /// Girdi dosyası.
        #[arg(short, long)]
        input: String,
        /// Çıktı dosyası.
        #[arg(short, long)]
        output: String,
        /// Parola (önerilmez: işlem listesinde görünür). --password-file ya da KAOTIK_PASSWORD verilmişse o kullanılır.
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Veriyi taşıyıcı dosyanın bitlerine gömer. Yük şifrelenmez: önce `encrypt` ile şifreleyin.
    StegoEmbed {
        /// Taşıyıcı dosya (yük bunun en düşük anlamlı bitlerine gömülür).
        #[arg(long)]
        carrier: String,
        /// Gömülecek veri (önce `encrypt` ile şifreleyin).
        #[arg(short, long)]
        input: String,
        /// Çıktı dosyası.
        #[arg(short, long)]
        output: String,
        /// Parola (önerilmez: işlem listesinde görünür). --password-file ya da KAOTIK_PASSWORD verilmişse o kullanılır.
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Taşıyıcı dosyadan gömülü veriyi çıkarır.
    StegoExtract {
        /// Girdi dosyası.
        #[arg(short, long)]
        input: String,
        /// Çıktı dosyası.
        #[arg(short, long)]
        output: String,
        /// Parola (önerilmez: işlem listesinde görünür). --password-file ya da KAOTIK_PASSWORD verilmişse o kullanılır.
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Dead-man switch zarfı uygular.
    SealSwitch {
        /// Zarflanacak şifreli dosya.
        #[arg(short, long)]
        input: String,
        /// Çıktı dosyası.
        #[arg(short, long)]
        output: String,
        /// Bu Unix saniyesinden sonra zarf açılmaz (sistem saatine bağlı; kriptografik kilit değildir).
        #[arg(long)]
        not_after_unix: u64,
        /// Süre dolduktan sonra zarfı açan acil durum anahtarı (Argon2id ile saklanır).
        #[arg(long)]
        emergency_key: Option<String>,
    },
    /// Dead-man switch zarfını açar.
    UnsealSwitch {
        /// Girdi dosyası.
        #[arg(short, long)]
        input: String,
        /// Çıktı dosyası.
        #[arg(short, long)]
        output: String,
        /// Süre dolmuşsa zarfı açan acil durum anahtarı.
        #[arg(long)]
        emergency_key: Option<String>,
    },
    /// İnkâr edilebilir dosya: görünen + (isteğe bağlı) gizli içerik, etiketsiz, iki eşit yarı.
    /// Gizli içerik verilmezse ikinci yarı rastgele doldurulur (bu yüzden ikinci yarının varlığı
    /// gizli içerik olduğunu kanıtlamaz). İki parola da normal `decrypt` ile açılır.
    PlausibleCreate {
        /// Görünen (zorla açtırılırsa verilecek) içerik.
        #[arg(long)]
        decoy_input: String,
        /// Gizli içerik (verilmezse ikinci yarı rastgele doldurulur).
        #[arg(long)]
        hidden_input: Option<String>,
        /// Çıktı dosyası.
        #[arg(short, long)]
        output: String,
        /// KAOTIK_DECOY_PASSWORD tanımlıysa o kullanılır.
        #[arg(long)]
        decoy_password: Option<String>,
        /// KAOTIK_HIDDEN_PASSWORD tanımlıysa o kullanılır.
        #[arg(long)]
        hidden_password: Option<String>,
        /// Her yarının en küçük boyu (ör. 50M, 2G). Her seferinde aynı değeri kullanmak, görünen
        /// içeriğin büyük dolgusunu sıradan kılar.
        #[arg(long)]
        reserve: Option<String>,
    },
    /// Plausible container açar; hangi parola verilirse o katman açılır.
    PlausibleOpen {
        /// Girdi dosyası.
        #[arg(short, long)]
        input: String,
        /// Çıktı dosyası.
        #[arg(short, long)]
        output: String,
        /// Parola (önerilmez: işlem listesinde görünür). --password-file ya da KAOTIK_PASSWORD verilmişse o kullanılır.
        #[arg(short, long)]
        password: Option<String>,
    },
    /// Eski/zayıf biçimli bir dosyayı güncel biçime taşır (BIP-360'taki "savunmasız
    /// çıktılardan zamanında göç" fikri): Kyber-768 (hibrit olmayan), PBKDF2'li kaotik,
    /// kesmeye açık AES v4 → Argon2id + doğrulanmış akış (AES v8) veya güncel kaotik.
    Migrate {
        /// Taşınacak eski dosya.
        #[arg(short, long)]
        input: String,
        /// Güncel biçimdeki yeni dosya.
        #[arg(short, long)]
        output: String,
        /// Mevcut parola. --password-file ya da KAOTIK_PASSWORD verilmişse o kullanılır.
        #[arg(short, long)]
        password: Option<String>,
        /// Eski dosya --strong-kdf ile yazıldıysa (yalnızca kaotik dosyalar). Yeni dosya da güçlü
        /// profille yazılır; bu yüzden --to kaotik gerekir (AES modunda güçlü profil yoktur).
        #[arg(long)]
        strong_kdf: bool,
        /// Yeni parola (zayıf parolayı yükseltmek için). Yoksa KAOTIK_NEW_PASSWORD; o da yoksa mevcut parola.
        #[arg(long)]
        new_password: Option<String>,
        /// Eski Kyber dosyaları için gizli anahtar dosyası.
        #[arg(long)]
        key_file: Option<String>,
        /// Hedef: aes (önerilen, akışlı) veya kaotik.
        #[arg(long, default_value = "aes")]
        to: String,
        /// Yeni dosyayı bu imza anahtarıyla imzala (--to kaotik). İmzalı dosyayı taşımak için gereklidir.
        #[arg(long, value_name = "SIGKEY")]
        sign_with: Option<String>,
        /// --sign-with, dosyayı imzalayandan farklı bir anahtarsa da kabul et (gönderen kimliği değişir).
        #[arg(long, requires = "sign_with")]
        new_signer: bool,
    },
    /// Parolasız şifreleme için anahtar çifti üretir: X25519 + ML-KEM-1024 + HQC-256 (üç matematik ailesi, kuantum sonrası).
    /// `<ad>.pub` paylaşılır; `<ad>.key` gizli tutulur (0600 izinle yazılır). Yeni anahtar (v3, kart v4)
    /// yalnızca dosya anahtarına bağlı (v6/v7) dosyaları açar: gönderen alıcılara farklı içerik
    /// gösteremez. Eski Kaotik sürümleri v4 karta şifreleyemez.
    Keygen {
        /// Dosya adı öneki: <ad>.key ve <ad>.pub yazılır.
        #[arg(short, long)]
        output: String,
        /// Gizli anahtarı ayrıca parolayla kilitle (--password-file ya da KAOTIK_PASSWORD). Varsayılan: parolasız.
        #[arg(long)]
        protect: bool,
        /// --protect ile: güçlü Argon2id profili (2 GiB, RFC 9106 ilk önerisi). Açarken bayrak gerekmez.
        #[arg(long, requires = "protect")]
        strong_kdf: bool,
        /// Gizli anahtarı dosya yerine işletim sisteminin anahtar zincirine koy
        /// (macOS Keychain / Windows Credential Manager / Linux keyutils). `--features keyring` gerekir.
        /// Linux keyutils yeniden başlatmada silinebilir; --protect ile parolalı <ad>.key de yazılır.
        #[arg(long)]
        keyring: Option<String>,
        /// Gizli anahtarı tek dosya yerine Shamir paylarına böl: "K/N" (örn. 3/5 → 5 pay, herhangi 3'ü
        /// yeter, 2 pay hiçbir şey söylemez). <ad>.share1..N yazılır, <ad>.key yazılmaz.
        #[arg(long)]
        split: Option<String>,
        /// Gizli anahtarı YubiKey'e bağla (HMAC-SHA1 challenge-response yuvası: 1 veya 2).
        /// Anahtar dosyası YubiKey takılı değilken açılamaz; parola da verilirse (--password-file ya da KAOTIK_PASSWORD) ikisi birden gerekir.
        /// `ykman` gerekir (KAOTIK_YKMAN ile başka yol verilebilir).
        #[arg(long)]
        yubikey: Option<u8>,
        /// Gizli anahtarı bu makinenin TPM 2.0 yongasına mühürle (tpm2-tools gerekir). Dosya başka
        /// makinede açılamaz; üretince hemen `paper-backup` ile kâğıt yedek alın. --protect ile PIN de gerekir
        /// (--password-file ya da KAOTIK_PASSWORD; yanlış PIN'ler TPM'in deneme kilidine sayılır).
        #[arg(long)]
        tpm: bool,
        /// --tpm ile: anahtar yalnızca bu PCR'ler (SHA-256) şimdiki değerlerindeyken açılır, örn. 7
        /// (Secure Boot) ya da 0,2,4,7. Önyükleme zinciri değişirse kâğıt yedekten geri yüklenir.
        #[arg(long, requires = "tpm")]
        tpm_pcr: Option<String>,
        /// Son kullanma: YYYY-MM-DD, <n>d, <n>y (örn. 2y) ya da never. Süresi dolan karta şifreleme
        /// reddedilir (eski dosyalar açılmaya devam eder). Varsayılan: süresiz.
        #[arg(long)]
        expires: Option<String>,
    },
    /// Mevcut gizli anahtarı Shamir paylarına böler (K/N). Anahtar parolalıysa --password-file ya da KAOTIK_PASSWORD.
    Split {
        /// Gizli anahtar dosyası (<ad>.key)
        #[arg(long)]
        key: String,
        /// "K/N", örn. 3/5
        #[arg(long)]
        split: String,
        /// Pay dosyalarının öneki: <önek>.share1..N
        #[arg(short, long)]
        output: String,
    },
    /// Paylardan gizli anahtar dosyasını yeniden kurar (en az eşik kadar --share).
    Combine {
        /// Pay dosyaları (en az eşik kadar; tekrarlanabilir).
        #[arg(long = "share", required = true)]
        shares: Vec<String>,
        /// Yazılacak gizli anahtar dosyası (<ad>.key, 0600)
        #[arg(short, long)]
        output: String,
    },
    /// Dosyayı alıcıların açık anahtarına şifreler. Parola yok, boyut sınırı yok.
    Seal {
        /// Şifrelenecek dosya ya da klasör (`-`: standart girdi).
        #[arg(short, long)]
        input: String,
        /// Çıktı dosyası.
        #[arg(short, long)]
        output: String,
        /// Alıcının açık anahtar dosyası (<ad>.pub). Birden çok alıcı için tekrarlayın
        /// (--to a.pub --to b.pub): her alıcı kendi gizli anahtarıyla açar.
        #[arg(long = "to", required = true)]
        to: Vec<String>,
        /// Gönderen olarak imzala (<ad>.sigkey; kilitliyse --password-file ya da KAOTIK_PASSWORD). İmza şifrenin içindedir
        /// ve alıcı listesine bağlıdır: alıcı dosyanın sizden geldiğini ve kendisine gönderildiğini doğrular.
        #[arg(long)]
        sign_with: Option<String>,
        /// Boyut gizleme dolgusunu (PADMÉ, en fazla ~%12) kapat.
        #[arg(long)]
        no_pad: bool,
        /// İptal sertifikaları (tekrarlanabilir). Kartın yanındaki <ad>.revoke da otomatik denetlenir.
        #[arg(long)]
        revoked: Vec<String>,
        /// Yalnızca bu ana anahtarın (<ad>.sigpub) onayladığı kartlara şifrele (tekrarlanabilir).
        /// Her kartın yanında `certify` ile üretilmiş <kart>.cert olmalı; yoksa ya da geçersizse RED.
        #[arg(long)]
        trust: Vec<String>,
        /// Eşik: dosyayı ancak K alıcı **birlikte** açabilir (ör. --threshold 2 ile 3 alıcıdan 2'si).
        /// Her alıcı yalnızca bir pay alır; tek başına hiçbiri açamaz.
        #[arg(long)]
        threshold: Option<u8>,
        /// Eski etiketli v3 biçimini yaz (yalnızca v1–v3 kartlarla; varsayılan etiketsiz v4–v7: dosyanın tamamı rastgele bayttan ayırt edilemez).
        #[arg(long)]
        labeled: bool,
        /// Bozulmaya karşı onarım verisi de yaz (<çıktı>.krep; yüzde, ör. 5). `kaotik repair-fix` ile onarılır.
        #[arg(long)]
        repair: Option<u8>,
        /// Boyut sınıfı: `pow2` (sonraki ikinin kuvveti, en az 64 KiB) ya da sabit boyut (ör. 16M):
        /// aynı sınıftaki dosyalar aynı boyda görünür. PADMÉ'nin (~%12) yerine geçer.
        #[arg(long)]
        size_class: Option<String>,
    },
    /// Eşikli dosyadan kendi payınızı çıkarır (dosyayı açmaz). Payı birleştirecek kişiye `--to` ile
    /// şifreleyin; o kişi `open --part` ile toplar.
    ShareOpen {
        /// Eşikli şifreli dosya.
        #[arg(short, long)]
        input: String,
        /// Çıkarılan pay dosyası.
        #[arg(short, long)]
        output: String,
        /// Gizli anahtar dosyası (<ad>.key). Parolayla kilitliyse --password-file ya da KAOTIK_PASSWORD.
        #[arg(long)]
        key: Option<String>,
        /// Gizli anahtarı işletim sistemi anahtar zincirinden al (keygen --keyring ile verilen ad).
        #[arg(long)]
        keyring: Option<String>,
        /// Gizli anahtar yerine Shamir payları (eşik kadar tekrarlayın). Anahtar diske yazılmaz.
        #[arg(long = "share")]
        shares: Vec<String>,
        /// Payı bu kişinin açık anahtarına şifrele (önerilir). Verilmezse pay düz yazılır.
        #[arg(long)]
        to: Option<String>,
    },
    /// `seal` ile şifrelenmiş dosyayı gizli anahtarla çözer. İmzalıysa gönderenin parmak izini gösterir.
    Open {
        /// `seal` ile şifrelenmiş dosya.
        #[arg(short, long)]
        input: String,
        /// Çıktı dosyası.
        #[arg(short, long)]
        output: String,
        /// Yalnızca bu göndericinin (<ad>.sigpub) geçerli imzasını taşıyan dosyayı kabul et.
        #[arg(long)]
        from: Option<String>,
        /// Gizli anahtar dosyası (<ad>.key). Parolayla kilitliyse --password-file ya da KAOTIK_PASSWORD.
        #[arg(long)]
        key: Option<String>,
        /// Gizli anahtarı işletim sistemi anahtar zincirinden al (keygen --keyring ile verilen ad).
        #[arg(long)]
        keyring: Option<String>,
        /// Gizli anahtar yerine Shamir payları (eşik kadar tekrarlayın). Anahtar diske yazılmaz.
        #[arg(long = "share")]
        shares: Vec<String>,
        /// Eşikli dosyalar: ek alıcı anahtarları (tekrarlanabilir).
        #[arg(long = "also-key")]
        also_keys: Vec<String>,
        /// Eşikli dosyalar: diğer alıcıların `share-open` ile çıkardığı paylar (tekrarlanabilir).
        #[arg(long = "part")]
        parts: Vec<String>,
    },
    /// Şifreli dosyanın alıcı listesini değiştirir (anahtar yenileme, kayıp anahtar, ekip değişikliği).
    /// v3–v7 dosyalarda yalnızca başlık yeniden yazılır (gövde ve gönderen imzası korunur);
    /// v1/v2 dosyalar v4–v7'ye çevrilir. Yeni alıcılardan biri v4 kartlıysa v4/v5 dosya bağlı
    /// (v6/v7) biçime geçer.
    Rekey {
        /// Alıcıları değiştirilecek şifreli dosya.
        #[arg(short, long)]
        input: String,
        /// Yeni alıcılara şifrelenmiş dosya.
        #[arg(short, long)]
        output: String,
        /// Şu anki alıcılardan birinin gizli anahtarı.
        #[arg(long)]
        key: Option<String>,
        /// Gizli anahtarı işletim sistemi anahtar zincirinden al (keygen --keyring ile verilen ad).
        #[arg(long)]
        keyring: Option<String>,
        /// Gizli anahtar yerine Shamir payları (eşik kadar tekrarlayın). Anahtar diske yazılmaz.
        #[arg(long = "share")]
        shares: Vec<String>,
        /// Yeni alıcılar (tam liste; eskiler çıkarılır).
        #[arg(long = "to", required = true)]
        to: Vec<String>,
        /// İptal sertifikaları (tekrarlanabilir). Kartın yanındaki <ad>.revoke da otomatik denetlenir.
        #[arg(long)]
        revoked: Vec<String>,
        /// Yalnızca bu ana anahtarın (<ad>.sigpub) onayladığı kartlara şifrele (tekrarlanabilir).
        /// Her kartın yanında `certify` ile üretilmiş <kart>.cert olmalı; yoksa ya da geçersizse RED.
        #[arg(long)]
        trust: Vec<String>,
    },
    /// Gizli anahtardan açık kartı yeniden üretir. v2 (tohumlu) anahtarlar v3, v3 anahtarlar v4 kart verir:
    /// X25519 + ML-KEM-1024 + HQC-256 (üç matematik ailesi; bu kartlara şifrelenen dosyalar v5 / v7 olur).
    Card {
        /// Gizli anahtar dosyası (<ad>.key). Parolayla kilitliyse --password-file ya da KAOTIK_PASSWORD.
        #[arg(long)]
        key: Option<String>,
        /// Gizli anahtarı işletim sistemi anahtar zincirinden al (keygen --keyring ile verilen ad).
        #[arg(long)]
        keyring: Option<String>,
        /// Gizli anahtar yerine Shamir payları (eşik kadar tekrarlayın). Anahtar diske yazılmaz.
        #[arg(long = "share")]
        shares: Vec<String>,
        /// Yazılacak açık anahtar kartı (<ad>.pub).
        #[arg(short, long)]
        output: String,
    },
    /// İptal sertifikası üretir (<ad>.revoke). Yayınlandığında bu anahtara şifreleme durur.
    /// Önceden üretip güvenli yerde saklayın: anahtar çalınır ya da kaybolursa yayınlarsınız.
    Revoke {
        /// Gizli anahtar dosyası (<ad>.key). Parolayla kilitliyse --password-file ya da KAOTIK_PASSWORD.
        #[arg(long)]
        key: Option<String>,
        /// Gizli anahtarı işletim sistemi anahtar zincirinden al (keygen --keyring ile verilen ad).
        #[arg(long)]
        keyring: Option<String>,
        /// Gizli anahtar yerine Shamir payları (eşik kadar tekrarlayın). Anahtar diske yazılmaz.
        #[arg(long = "share")]
        shares: Vec<String>,
        /// Yazılacak iptal sertifikası (<ad>.revoke).
        #[arg(short, long)]
        output: String,
    },
    /// Gizli anahtarı kâğıda yazılacak kelimelere çevirir (27 kelime; --split K/N ile 33'er kelimelik paylar).
    PaperBackup {
        /// Gizli anahtar dosyası (<ad>.key). Parolayla kilitliyse --password-file ya da KAOTIK_PASSWORD.
        #[arg(long)]
        key: Option<String>,
        /// Gizli anahtarı işletim sistemi anahtar zincirinden al (keygen --keyring ile verilen ad).
        #[arg(long)]
        keyring: Option<String>,
        /// Gizli anahtar yerine Shamir payları (eşik kadar tekrarlayın). Anahtar diske yazılmaz.
        #[arg(long = "share")]
        shares: Vec<String>,
        /// Kelimeleri K/N Shamir paylarına böl (ör. 2/3; her pay 33 kelime).
        #[arg(long)]
        split: Option<String>,
    },
    /// Kâğıttaki kelimelerden anahtarı geri kurar (standart girdiden okur): <ad>.key ve <ad>.pub.
    PaperRestore {
        /// Ad öneki: <ad>.key ve <ad>.pub yazılır.
        #[arg(short, long)]
        output: String,
        /// Gizli anahtarı parolayla kilitle (--password-file ya da KAOTIK_PASSWORD).
        #[arg(long)]
        protect: bool,
        /// --protect ile: güçlü Argon2id profili (2 GiB, RFC 9106 ilk önerisi). Açarken bayrak gerekmez.
        #[arg(long, requires = "protect")]
        strong_kdf: bool,
    },
    /// İmza anahtar çifti üretir: Ed25519 + ML-DSA-87 + SLH-DSA (üç matematik ailesi).
    /// <ad>.sigkey gizli (0600), <ad>.sigpub paylaşılır.
    SignKeygen {
        /// Ad öneki: <ad>.sigkey ve <ad>.sigpub yazılır.
        #[arg(short, long)]
        output: String,
        /// Gizli anahtarı parolayla kilitle (--password-file ya da KAOTIK_PASSWORD).
        #[arg(long)]
        protect: bool,
        /// --protect ile: güçlü Argon2id profili (2 GiB, RFC 9106 ilk önerisi). Açarken bayrak gerekmez.
        #[arg(long, requires = "protect")]
        strong_kdf: bool,
    },
    /// Dosyayı imzalar (varsayılan çıktı: <dosya>.sig).
    Sign {
        /// İmzalanacak dosya.
        #[arg(short, long)]
        input: String,
        /// İmza gizli anahtarı (<ad>.sigkey). Kilitliyse --password-file ya da KAOTIK_PASSWORD.
        #[arg(long)]
        key: String,
        /// İmza dosyası (varsayılan: <dosya>.sig).
        #[arg(short, long)]
        output: Option<String>,
    },
    /// İmzayı doğrular: üç imzanın üçü de geçerli olmalı. Başarısızlıkta çıkış kodu 1.
    VerifySig {
        /// İmzası doğrulanacak dosya.
        #[arg(short, long)]
        input: String,
        /// İmza dosyası (varsayılan: <dosya>.sig)
        #[arg(long)]
        sig: Option<String>,
        /// İmzalayanın açık anahtarı (<ad>.sigpub)
        #[arg(long = "pub")]
        public: String,
    },
    /// Zaman kilidi: dosya ancak yaklaşık bu kadar **sıralı** hesaplamadan sonra açılır (ör. 30m, 24h,
    /// 7d). Süre kaotik'in bu bilgisayardaki hızıyla ölçülür; eniyilenmiş yazılım (GMP) ~2–3 kat, daha hızlı işlemci birkaç kat daha, özel donanım (ASIC) çok daha erken açabilir.
    TimelockLock {
        /// Kilitlenecek dosya ya da klasör.
        #[arg(short, long)]
        input: String,
        /// Zaman kilitli çıktı.
        #[arg(short, long)]
        output: String,
        /// Bu makinede açma süresi (s, m, h, d).
        #[arg(long)]
        duration: String,
    },
    /// Zaman kilitli dosyayı açar (sıralı hesaplar; ilerleme 30 s'de bir kaydedilir, kesilirse kaldığı
    /// yerden sürer: en çok son 30 s yitirilir).
    TimelockOpen {
        /// Zaman kilitli dosya.
        #[arg(short, long)]
        input: String,
        /// Açılmış çıktı.
        #[arg(short, long)]
        output: String,
        /// İlerleme dosyası (varsayılan: <girdi>.progress).
        #[arg(long)]
        checkpoint: Option<String>,
    },
    /// Kabuk tamamlama betiği yazar (stdout). Örn: `kaotik completions bash > /etc/bash_completion.d/kaotik`.
    Completions {
        /// Kabuk: bash, zsh, fish, elvish ya da powershell.
        shell: clap_complete::Shell,
    },
    /// Man sayfalarını (kaotik.1 ve her alt komut için kaotik-<komut>.1) klasöre yazar.
    Man {
        /// Man sayfalarının yazılacağı klasör.
        #[arg(long, default_value = ".")]
        dir: String,
    },
    /// Şifreleme kartını ana imza anahtarıyla onaylar (ana anahtar → alt anahtar). Çıktı: <kart>.cert.
    /// Ana anahtar çevrimdışı kalabilir; yeni kart çıkardığınızda yalnızca onu da onaylarsınız.
    Certify {
        /// Onaylanacak kart (<ad>.pub).
        #[arg(long)]
        card: String,
        /// Ana imza anahtarı (<ad>.sigkey; kilitliyse --password-file ya da KAOTIK_PASSWORD).
        #[arg(long = "with")]
        with: String,
        /// Kartın sahibi (ör. "Ali Yılmaz <ali@ornek>"); sertifikaya imzayla bağlanır.
        #[arg(long, default_value = "")]
        label: String,
        /// Varsayılan: <kart>.cert
        #[arg(short, long)]
        output: Option<String>,
    },
    /// Bir açık anahtarın (veya imza anahtarının) parmak izini gösterir: onaltılık, 12 kelime ve
    /// isteğe bağlı QR. Karşı tarafla telefonda ya da yüz yüze karşılaştırmak için.
    Fingerprint {
        /// Açık anahtar kartı (.pub) veya imza açık anahtarı.
        file: String,
        /// Terminale QR kodu da çiz (telefon kamerasıyla okunur).
        #[arg(long)]
        qr: bool,
    },
    /// Onarım verisi üretir (<dosya>.krep): disk bozulmasında dosyayı geri kurmak için Reed–Solomon.
    RepairCreate {
        /// Onarım verisi üretilecek dosya.
        #[arg(short, long)]
        input: String,
        /// Onarım verisinin dosyaya oranı (yüzde). %5 → ~%5 ek yer; aynı oranda bozulma onarılır.
        #[arg(long, default_value_t = 5)]
        percent: u8,
        /// Varsayılan: <girdi>.krep
        #[arg(short, long)]
        output: Option<String>,
    },
    /// Dosyayı onarım verisiyle denetler (değiştirmez).
    RepairCheck {
        /// Denetlenecek dosya.
        #[arg(short, long)]
        input: String,
        /// Varsayılan: <girdi>.krep
        #[arg(long)]
        with: Option<String>,
    },
    /// Bozuk dosyayı onarım verisiyle onarır.
    RepairFix {
        /// Onarılacak dosya.
        #[arg(short, long)]
        input: String,
        /// Onarım verisi (varsayılan: <girdi>.krep).
        #[arg(long)]
        with: Option<String>,
        /// Onarılmış dosya (varsayılan: girdinin yerine, güvenli biçimde).
        #[arg(short, long)]
        output: Option<String>,
    },
    /// Dosyanın ne olduğunu gösterir (etiketli dosyada biçim ve sürüm; anahtar kartı, son kullanma…;
    /// etiketsiz v12 / seal v4–v7 dosyada yalnızca "tanınabilir etiket yok").
    /// Hiçbir şey çözmez, parola/anahtar istemez.
    Info {
        /// İncelenecek dosya.
        input: String,
    },
    /// Bilinen-cevap öz testlerini çalıştırır (her başlangıçta zaten otomatik çalışır).
    Selftest,
    /// Parolanın tahmini gücünü gösterir (yapay zekâ destekli tahmine karşı kalıp analizi).
    CheckPassword {
        /// --password-file ya da KAOTIK_PASSWORD verilmişse o kullanılır.
        #[arg(short, long)]
        password: Option<String>,
    },
}

/// `--trust` ile verilen ana imza açık anahtarlarını yükler (sertifika ve iptal doğrulaması için).
fn load_trusted(paths: &[String]) -> kaotik::Result<Vec<kaotik::signfile::VerifyingKey>> {
    paths.iter().map(|p| kaotik::signfile::VerifyingKey::from_bytes(&std::fs::read(p)?)).collect()
}

/// Kartın yanındaki sertifika (`<kart>.cert`).
fn cert_path(card: &str) -> String {
    format!("{card}.cert")
}

/// Alıcı kartlarını yükler: süre, iptal ve (`trusted` boş değilse) ana anahtar onayı denetlenir.
fn load_public_keys(
    paths: &[String],
    revoked: &[String],
    trusted: &[kaotik::signfile::VerifyingKey],
) -> kaotik::Result<Vec<kaotik::hybrid::HybridKemPublicKey>> {
    let mut certs = revoked.iter().map(std::fs::read).collect::<io::Result<Vec<_>>>()?;
    let today = kaotik::keyfile::today_days();
    paths
        .iter()
        .map(|p| {
            let raw = std::fs::read(p)?;
            let card = kaotik::keyfile::PublicCard::parse(&raw)?;
            if !trusted.is_empty() {
                let cp = cert_path(p);
                let c = std::fs::read(&cp).map_err(|_| {
                    kaotik::Error::Crypto(format!("{p}: no certificate ({cp}); refusing an uncertified card"))
                })?;
                let cert = kaotik::cert::Certificate::parse(&c)?;
                cert.verify_trusted(&raw, trusted).map_err(|e| match e {
                    kaotik::Error::Crypto(m) | kaotik::Error::Format(m) => kaotik::Error::Crypto(format!("{p}: {m}")),
                    other => other,
                })?;
                eprintln!("{p}: certified by {}{}", cert.signer.fingerprint(), label_suffix(&cert.label));
            }
            let sibling = std::path::Path::new(p).with_extension("revoke");
            if let Ok(c) = std::fs::read(&sibling) {
                certs.push(c);
            }
            card.check_usable(today, &certs).map_err(|e| match e {
                kaotik::Error::Format(m) => kaotik::Error::Format(format!("{p}: {m}")),
                other => other,
            })?;
            Ok(card.pk)
        })
        .collect()
}

fn load_signing_key(path: &str) -> kaotik::Result<kaotik::signfile::SigningKey> {
    let raw = kaotik::memlock::Locked::read_file(path)?;
    let pw = env_password().filter(|s| !s.is_empty()).map(Zeroizing::new);
    kaotik::signfile::SigningKey::from_bytes(&raw, pw.as_deref().map(|s| s.as_str()))
}

/// `--key` / `--keyring` / `--share` seçeneklerinden tam olarak biri.
fn select_secret_key(
    key: Option<String>,
    keyring: Option<String>,
    shares: &[String],
) -> kaotik::Result<kaotik::hybrid::HybridKemSecretKey> {
    select_key_material(key, keyring, shares).map(kaotik::keyfile::KeyMaterial::into_kem)
}

fn select_key_material(
    key: Option<String>,
    keyring: Option<String>,
    shares: &[String],
) -> kaotik::Result<kaotik::keyfile::KeyMaterial> {
    match (key, keyring, shares.is_empty()) {
        (Some(path), None, true) => load_key_material(&kaotik::memlock::Locked::read_file(&path)?),
        (None, Some(name), true) => load_key_material(&keyring_load(&name)?),
        (None, None, false) => load_shares(shares),
        _ => Err(kaotik::Error::Format("Give exactly one of --key, --keyring or --share".into())),
    }
}

/// Çözmeden önce soyulması gereken dış katman etiketleri (dead-man sarmalayıcı).
fn is_layer_magic(m: &[u8; 4]) -> bool {
    m == b"DMS1" || m == b"DMS2"
}

fn parse_size_class(s: Option<&str>) -> kaotik::Result<Option<kaotik::frame::SizeClass>> {
    s.map(|v| {
        kaotik::frame::SizeClass::parse(v)
            .ok_or_else(|| kaotik::Error::Format(format!("Invalid --size-class: {v} (use pow2 or a size like 16M)")))
    })
    .transpose()
}

/// "90s", "30m", "24h", "7d" → saniye.
fn parse_duration(s: &str) -> kaotik::Result<u64> {
    let t = s.trim();
    let (num, mul) = match t.chars().last() {
        Some('s') => (&t[..t.len() - 1], 1u64),
        Some('m') => (&t[..t.len() - 1], 60),
        Some('h') => (&t[..t.len() - 1], 3600),
        Some('d') => (&t[..t.len() - 1], 86_400),
        _ => (t, 1),
    };
    num.trim()
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mul))
        .filter(|&n| n > 0)
        .ok_or_else(|| kaotik::Error::Format(format!("Invalid duration: {s} (use e.g. 90s, 30m, 24h, 7d)")))
}

fn human_duration(secs: u64) -> String {
    match secs {
        0..=119 => format!("{secs}s"),
        120..=7199 => format!("{}m", secs / 60),
        7200..=172_799 => format!("{:.1}h", secs as f64 / 3600.0),
        _ => format!("{:.1}d", secs as f64 / 86_400.0),
    }
}

/// "500", "64K", "50M", "2G" → bayt.
fn parse_size(s: &str) -> kaotik::Result<u64> {
    let t = s.trim();
    let (num, mul) = match t.chars().last().map(|c| c.to_ascii_uppercase()) {
        Some('K') => (&t[..t.len() - 1], 1u64 << 10),
        Some('M') => (&t[..t.len() - 1], 1 << 20),
        Some('G') => (&t[..t.len() - 1], 1 << 30),
        _ => (t, 1),
    };
    num.trim()
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(mul))
        .ok_or_else(|| kaotik::Error::Format(format!("Invalid size: {s} (use e.g. 500K, 50M, 2G)")))
}

fn parse_expiry(s: &str) -> kaotik::Result<u32> {
    let bad = || kaotik::Error::Format("--expires must be YYYY-MM-DD, <n>d, <n>y or never".into());
    let s = s.trim();
    if s.eq_ignore_ascii_case("never") {
        return Ok(0);
    }
    let today = kaotik::keyfile::today_days();
    // Tarih biçimiyle aynı üst sınır: 9999-12-31.
    let last = kaotik::date::days_from_civil(9999, 12, 31).and_then(|d| u32::try_from(d).ok()).ok_or_else(bad)?;
    let within = |d: u32| -> kaotik::Result<u32> {
        if d > last {
            return Err(kaotik::Error::Format("--expires is too far in the future (after 9999-12-31)".into()));
        }
        Ok(d)
    };
    let count = |n: &str| -> kaotik::Result<u32> { n.parse::<u32>().ok().filter(|&n| n > 0).ok_or_else(bad) };
    if let Some(n) = s.strip_suffix('d') {
        return within(today.checked_add(count(n)?).ok_or_else(bad)?);
    }
    if let Some(n) = s.strip_suffix('y') {
        // Takvim yılı: bugünün ayı ve günü, n yıl sonra (29 Şubat artık olmayan yılda 28 Şubat).
        let (y, mo, d) = kaotik::date::civil_from_days(i64::from(today));
        let y = i32::try_from(count(n)?).ok().and_then(|n| y.checked_add(n)).filter(|&y| y <= 9999);
        let Some(y) = y else {
            return Err(kaotik::Error::Format("--expires is too far in the future (after 9999-12-31)".into()));
        };
        let days = (28..=d).rev().find_map(|d| kaotik::date::days_from_civil(y, mo, d)).ok_or_else(bad)?;
        return within(u32::try_from(days).map_err(|_| bad())?);
    }
    let p: Vec<&str> = s.split('-').collect();
    let [y, m, d] = p.as_slice() else { return Err(bad()) };
    let y: i32 = y.parse().map_err(|_| bad())?;
    if !(1970..=9999).contains(&y) {
        return Err(bad());
    }
    let days = kaotik::date::days_from_civil(y, m.parse().map_err(|_| bad())?, d.parse().map_err(|_| bad())?)
        .and_then(|d| u32::try_from(d).ok())
        .ok_or_else(bad)?;
    if days <= today {
        return Err(kaotik::Error::Format("--expires must be in the future".into()));
    }
    Ok(days)
}

/// UNIX gün numarası → `YYYY-MM-DD`.
fn format_day(days: u32) -> String {
    let (y, m, d) = kaotik::date::civil_from_days(i64::from(days));
    format!("{y:04}-{m:02}-{d:02}")
}

/// Yeni anahtarın açık kartını yazar (üzerine yazmadan) ve parmak izini gösterir.
fn write_public_card(km: &kaotik::keyfile::KeyMaterial, pub_path: &str) -> kaotik::Result<()> {
    let card = km.public_card();
    write_new_public(pub_path, &card)?;
    eprintln!("Public key: {pub_path} (share this)");
    if km.expires_days() != 0 {
        eprintln!("Expires: {}", format_day(km.expires_days()));
    }
    print_fingerprint(&kaotik::keyfile::PublicCard::parse(&card)?.fingerprint(), false)
}

fn label_suffix(label: &str) -> String {
    if label.is_empty() { String::new() } else { format!(" ({label})") }
}

/// Kartın yanında sertifika varsa kim onaylamış, geçerli mi.
fn print_cert_status(card_path: &str, raw: &[u8]) {
    let Ok(c) = std::fs::read(cert_path(card_path)) else { return };
    match kaotik::cert::Certificate::parse(&c) {
        Ok(cert) => {
            let ok = if cert.verify(raw).is_ok() { "valid" } else { "INVALID" };
            println!(
                "Certified:   by {}{} on {} ({ok})",
                cert.signer.fingerprint(),
                label_suffix(&cert.label),
                format_day(cert.issued_days)
            );
        }
        Err(_) => println!("Certified:   {} is not a valid certificate", cert_path(card_path)),
    }
}

/// Parmak izini onaltılık + 12 kelime (+ istenirse terminal QR) olarak yazar.
fn print_fingerprint(fp: &str, qr: bool) -> kaotik::Result<()> {
    println!("Fingerprint: {fp}");
    println!("Words:       {}", kaotik::paper::fingerprint_words(fp)?);
    if qr {
        print!("{}", kaotik::qr::Qr::encode(fp.as_bytes())?.to_terminal());
    }
    Ok(())
}

/// Parolalı (kaotik v11/v12) dosyada imza bilgisi; imzasız dosyada yalnızca `--from` varsa konuşur.
fn check_frame_sender(
    info: Option<&kaotik::frame::FrameInfo>,
    expected: Option<&kaotik::signfile::VerifyingKey>,
) -> kaotik::Result<()> {
    let signer = info.and_then(|i| i.signer.as_ref());
    if let Some(s) = signer {
        eprintln!("Signed by: {} (Ed25519 + ML-DSA-87 + SLH-DSA, valid)", s.fingerprint());
    }
    if let Some(exp) = expected {
        if !signer.is_some_and(|s| s.to_bytes() == exp.to_bytes()) {
            return Err(kaotik::Error::Crypto(format!("File is not signed by {}", exp.fingerprint())));
        }
    }
    Ok(())
}

/// Gönderen bilgisini yazar; `--from` verildiyse eşleşmeyi zorunlu kılar.
fn check_sender(
    info: &kaotik::keyfile::OpenInfo,
    expected: Option<&kaotik::signfile::VerifyingKey>,
) -> kaotik::Result<()> {
    match (&info.signer, expected) {
        (Some(s), _) => {
            eprintln!("Signed by: {} (Ed25519 + ML-DSA-87 + SLH-DSA, valid)", s.fingerprint());
            if info.signed_for_me == Some(false) {
                eprintln!(
                    "WARNING: the signer did not encrypt this file for your key. It was re-encrypted by \
                     someone else (forwarded or rekeyed); the content is authentic, the delivery is not."
                );
            }
        }
        (None, _) => eprintln!("Not signed: the sender is unknown."),
    }
    if let Some(exp) = expected {
        let ok = info.signer.as_ref().is_some_and(|s| s.to_bytes() == exp.to_bytes());
        if !ok {
            return Err(kaotik::Error::Crypto(format!("File is not signed by {}", exp.fingerprint())));
        }
    }
    Ok(())
}

/// `kaotik info`: başlıktan okunabilenler. İçerik, imzacı, dosya adları şifrenin içindedir.
fn print_info(path: &str) -> kaotik::Result<()> {
    let mut f = File::open(path)?;
    let size = f.metadata()?.len();
    let mut head = Vec::new();
    (&mut f).take(4096).read_to_end(&mut head)?;
    let magic: &[u8] = &head[..head.len().min(4)];
    let ver = head.get(4).copied().unwrap_or(0);
    let say = |what: &str| println!("{path}: {what}");
    match magic {
        b"KAOS" if head.len() >= 7 => {
            let v = u16::from_le_bytes([head[4], head[5]]);
            let (name, note) = match (head[6], v) {
                (kaotik::format::FORMAT_KAOTIK, 11) => ("kaotik v11", "chaotic + XChaCha20-Poly1305 + AES-256-GCM, Argon2id; PADMÉ size hiding; any signature is inside the encryption"),
                (kaotik::format::FORMAT_KAOTIK, 10) => ("kaotik v10", "chaotic + XChaCha20-Poly1305 + AES-256-GCM, Argon2id"),
                (kaotik::format::FORMAT_KAOTIK, 9) => ("kaotik v9", "legacy single-block cascade (read-only)"),
                (kaotik::format::FORMAT_KAOTIK, _) => ("kaotik (legacy)", "read-only; re-encrypt with `migrate`"),
                (kaotik::format::FORMAT_AES, _) => ("AES-256-GCM stream", "Argon2id"),
                (kaotik::format::FORMAT_KYBER, _) => ("Kyber (legacy mode)", "needs the --key-out file"),
                _ => ("unknown KAOS format", ""),
            };
            say(&format!("password-encrypted, {name} (format version {v}), {size} bytes"));
            if !note.is_empty() {
                println!("  {note}");
            }
            let structure = kaotik::verify_file(File::open(path)?);
            println!("  structure: {}", if structure.is_ok() { "valid (not decrypted)" } else { "INVALID" });
        }
        b"KPQF" => {
            let (v, n) = kaotik::keyfile::inspect(File::open(path)?)?;
            say(&format!("key-encrypted (seal) v{v}, {n} recipient(s), {size} bytes"));
            match v {
                3 => println!("  sender signature, folder flag and real size are inside the encryption (visible to recipients only)"),
                _ => println!("  older format; `kaotik rekey` converts it to v4–v7"),
            }
            println!("  recipients are not identified in the file (no key IDs)");
        }
        b"KPQP" => {
            let card_raw = std::fs::read(path)?;
            let card = kaotik::keyfile::PublicCard::parse(&card_raw)?;
            say(&format!(
                "public key card v{ver} ({})",
                if card.pk.has_hqc() { "X25519 + ML-KEM-1024 + HQC-256: three math families" } else { "X25519 + ML-KEM-1024" }
            ));
            if !card.pk.has_hqc() {
                println!("  older card: files to it use seal v4/v6 (two families); the owner can make a v3 card with `kaotik card`");
            }
            if card.pk.requires_commitment() {
                println!("  files to it are bound to one file key (seal v6/v7): every recipient gets the same content");
            }
            print_cert_status(path, &card_raw);
            println!("  fingerprint: {}", card.fingerprint());
            println!("  words: {}", kaotik::paper::fingerprint_words(&card.fingerprint())?);
            match card.expires_days {
                0 => println!("  expires: never"),
                d if card.is_expired(kaotik::keyfile::today_days()) => println!("  expires: {} (EXPIRED)", format_day(d)),
                d => println!("  expires: {}", format_day(d)),
            }
            let rev = std::path::Path::new(path).with_extension("revoke");
            if let Ok(c) = std::fs::read(&rev) {
                if card.is_revoked_by(&c) {
                    println!("  REVOKED ({})", rev.display());
                }
            }
        }
        b"KPQS" => say(&format!(
            "SECRET key v{ver}{} — keep private",
            match ver {
                2 => " (seed; paper backup possible)",
                3 => " (seed; paper backup possible; opens only bound v6/v7 files)",
                _ => "",
            }
        )),
        b"KKEY" => say("SECRET key, password-locked (Argon2id)"),
        b"KYBK" => say("SECRET key, bound to a YubiKey"),
        b"KTPM" => {
            say("SECRET key, sealed to a TPM 2.0 chip (opens only on that machine)");
            let (pin, pcrs) = tpm::describe(&std::fs::read(path)?);
            if pin {
                println!("  PIN required (Argon2id; wrong PINs count towards the TPM lockout)");
            }
            if let Some(p) = pcrs {
                println!("  bound to PCR {p} (SHA-256): opens only while the boot chain is unchanged");
            }
        }
        b"KSHR" if head.len() > 6 => say(&format!("key share #{} (any {} shares recover the key)", head[6], head[5])),
        b"KSGP" => {
            let vk = kaotik::signfile::VerifyingKey::from_bytes(&std::fs::read(path)?)?;
            say("signing public key (Ed25519 + ML-DSA-87 + SLH-DSA)");
            println!("  fingerprint: {}", vk.fingerprint());
            println!("  words: {}", kaotik::paper::fingerprint_words(&vk.fingerprint())?);
        }
        b"KSGS" => say("SECRET signing key — keep private"),
        b"KCRT" => {
            let cert = kaotik::cert::Certificate::parse(&std::fs::read(path)?)?;
            say("card certificate (master key → encryption card)");
            println!("  claimed signer (not verified): {}{}", cert.signer.fingerprint(), label_suffix(&cert.label));
            println!("  issued: {}", format_day(cert.issued_days));
        }
        b"KSIG" => say("detached signature (Ed25519 + ML-DSA-87 + SLH-DSA); check with verify-sig"),
        b"KREP" => say("repair data (Reed-Solomon) for the file next to it; use with repair-check / repair-fix"),
        b"KTLK" => say("time-locked file; open with timelock-open"),
        b"KPRT" => say("threshold part from one recipient (open --part)"),
        b"DMS1" | b"DMS2" => say("dead-man envelope around an encrypted file; remove with unseal-switch"),
        b"CHFF" => say("chaff container (real packets hidden among decoys); unpack with chaff-unpack"),
        b"PDN1" => say("deniable two-password container (older labeled form); open with plausible-open"),
        b"ENP1" | b"ENP2" => say("entropy-poisoned wrapper around an encrypted file; decrypt with --entropy-poison"),
        b"QCN1" | b"QCN2" => say("quantum-canary wrapper around an encrypted file; decrypt with --quantum-canary"),
        b"KREV" => say("revocation certificate; place it next to the public key as <name>.revoke"),
        _ => say(&format!(
            "no recognizable label ({size} bytes). Either not a Kaotik file, or a stealth Kaotik file \
             (password v12 / sealed v4–v7): those are deliberately indistinguishable from random bytes, so only \
             the right password (`decrypt`) or key (`open`) can tell."
        )),
    }
    Ok(())
}

/// Gizli anahtar dosyası: düz (KPQS), parolalı (KKEY), YubiKey'e bağlı (KYBK) ya da TPM'e mühürlü (KTPM).
fn load_key_material(raw: &[u8]) -> kaotik::Result<kaotik::keyfile::KeyMaterial> {
    if tpm::is_sealed(raw) {
        let pin = if tpm::needs_pin(raw) { env_password().map(Zeroizing::new) } else { None };
        return kaotik::keyfile::KeyMaterial::from_bytes(&tpm::unseal(raw, pin.as_deref().map(|s| s.as_str()))?, None);
    }
    if yubikey::is_locked(raw) {
        return kaotik::keyfile::KeyMaterial::from_bytes(&yubikey::unlock(raw)?, None);
    }
    let pw = env_password().filter(|s| !s.is_empty()).map(Zeroizing::new);
    kaotik::keyfile::KeyMaterial::from_bytes(raw, pw.as_deref().map(|s| s.as_str()))
}

/// TPM 2.0 (Linux/Windows `tpm2-tools`): gizli anahtar bu makinenin TPM yongasına **mühürlenir**.
/// Anahtar dosyası (`KTPM`) TPM'in dışında açılamaz: dosya kopyalansa bile başka makinede ya da
/// TPM sıfırlandıktan sonra işe yaramaz (önce `paper-backup` alın!). Sır yalnızca boru üzerinden
/// geçer; komut satırına yazılmaz. PIN'li v2 mühürlemede ara sır `T` bir an 0600 geçici dosyada
/// durur (Linux'ta RAM'deki `/dev/shm`'de, başka sistemlerde geçici dizinde). Mühürlü nesne `fixedtpm|fixedparent`'tır (TPM'den
/// dışarı kopyalanamaz). `TPM2TOOLS_TCTI` ile başka TPM (ör. swtpm) seçilebilir.
///
/// v1: `"KTPM" || 1 || u32 |pub| || pub || u32 |priv| || priv`; mühürlü veri anahtarın kendisidir.
///
/// v2 (PIN ve/veya PCR): `"KTPM" || 2 || bayrak(1) || pcr_maskesi(u32 BE) || tuz(32) ||
/// m,t,p(3 × u32 BE) || u32 |pub| || pub || u32 |priv| || priv || gövde`. TPM'de yalnızca 32
/// baytlık rastgele `T` mühürlüdür. PIN varsa `a = Argon2id(PIN, tuz)`; TPM yetkisi `a`'dan,
/// dosya anahtarı `T` ile `a`'dan türetilir; `gövde` = anahtarın kendisi, bu anahtarla ve
/// öncesindeki tüm baytlar AAD olmak üzere şifreli. Yanlış PIN TPM'in deneme kilidine (DA) sayılır;
/// TPM veri yolunu dinleyen saldırgan da PIN başına Argon2id öder. PCR bayrağında `T` yalnızca
/// seçilen PCR'ler (SHA-256 bankası) mühürleme anındaki değerlerdeyken açılır: önyükleme zinciri
/// (ör. Secure Boot, PCR 7) değişirse anahtar açılmaz, kâğıt yedekten geri yüklenir.
mod tpm {
    use std::io::Write;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use zeroize::Zeroizing;

    const MAGIC: &[u8; 4] = b"KTPM";
    const FLAG_PIN: u8 = 1;
    const FLAG_PCR: u8 = 2;
    const V2_FIXED: usize = 4 + 1 + 1 + 4 + 32 + 12;

    pub fn is_sealed(b: &[u8]) -> bool {
        b.len() > 13 && &b[..4] == MAGIC && (b[4] == 1 || b[4] == 2)
    }

    /// v2 dosyası PIN istiyor mu?
    pub fn needs_pin(b: &[u8]) -> bool {
        b.len() > 5 && b[4] == 2 && b[5] & FLAG_PIN != 0
    }

    /// Açıklama için: (PIN, PCR listesi).
    pub fn describe(b: &[u8]) -> (bool, Option<String>) {
        if b.len() < V2_FIXED || b[4] != 2 {
            return (false, None);
        }
        let mask = u32::from_be_bytes(b[6..10].try_into().expect("4"));
        (b[5] & FLAG_PIN != 0, (b[5] & FLAG_PCR != 0).then(|| pcr_list(mask)))
    }

    fn err(m: String) -> kaotik::Error {
        kaotik::Error::Format(format!("TPM: {m}"))
    }

    /// "0,7" → maske (SHA-256 bankası, PCR 0–23).
    pub fn parse_pcrs(s: &str) -> kaotik::Result<u32> {
        let mut mask = 0u32;
        for p in s.split(',') {
            let n: u32 = p.trim().parse().map_err(|_| err(format!("bad PCR number \"{p}\" (use e.g. 0,7)")))?;
            if n > 23 {
                return Err(err(format!("PCR {n} does not exist (0-23)")));
            }
            mask |= 1 << n;
        }
        Ok(mask)
    }

    fn pcr_list(mask: u32) -> String {
        (0..24).filter(|i| mask & (1 << i) != 0).map(|i| i.to_string()).collect::<Vec<_>>().join(",")
    }

    /// Geçici çalışma dizini (TPM bağlam dosyaları; PIN'li v2 mühürlemede bir an `T`). 0700 ile
    /// atomik kurulur, düşerken silinir.
    struct Work(PathBuf, Option<Vec<String>>);
    impl Drop for Work {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// TPM'de şu an yüklü geçici nesne ve oturum tutamaçları. Çekirdek kaynak yöneticisinde
    /// (`/dev/tpmrm0`) her bağlantı yalnızca kendisininkini görür: liste boş döner.
    fn handles() -> Option<Vec<String>> {
        let mut v = Vec::new();
        for cap in ["handles-transient", "handles-loaded-session", "handles-saved-session"] {
            let out = run(&["tpm2_getcap", cap], None).ok()?;
            v.extend(
                String::from_utf8_lossy(&out)
                    .lines()
                    .filter_map(|l| l.trim().strip_prefix("- "))
                    .filter(|h| h.starts_with("0x"))
                    .map(str::to_owned),
            );
        }
        Some(v)
    }
    fn work() -> kaotik::Result<Work> {
        let mut r = [0u8; 8];
        kaotik::crypto::random_bytes(&mut r)?;
        // Linux'ta RAM'deki `/dev/shm` (PIN'li mühürlemede `T` bir an burada durur: diske inmez).
        let name = format!("kaotik-tpm-{}", u64::from_le_bytes(r));
        #[allow(unused_mut)]
        let mut b = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            b.mode(0o700);
        }
        let shm = std::path::Path::new("/dev/shm").join(&name);
        if cfg!(target_os = "linux") && b.create(&shm).is_ok() {
            return Ok(Work(shm, handles()));
        }
        let d = std::env::temp_dir().join(&name);
        b.create(&d)?;
        Ok(Work(d, handles()))
    }

    fn run(args: &[&str], stdin: Option<&[u8]>) -> kaotik::Result<Zeroizing<Vec<u8>>> {
        let tool = args[0];
        let mut child = Command::new(tool)
            .args(&args[1..])
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| err(format!("cannot run {tool}: {e} (install tpm2-tools)")))?;
        if let Some(data) = stdin {
            let mut si = child.stdin.take().expect("piped");
            si.write_all(data)?;
        }
        let out = child.wait_with_output()?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr);
            let last = msg.lines().rfind(|l| l.contains("ERROR")).unwrap_or("failed");
            return Err(err(format!("{tool}: {}", last.trim())));
        }
        Ok(Zeroizing::new(out.stdout))
    }

    fn p(w: &Work, name: &str) -> String {
        w.0.join(name).to_string_lossy().into_owned()
    }

    /// Kaynak yöneticisi olmayan TPM'lerde (swtpm) geçici nesneler ve oturumlar birikmesin: yalnızca
    /// iş başladıktan sonra ortaya çıkan tutamaçlar silinir, başka programlarınkine dokunulmaz.
    /// Başlangıç listesi alınamadıysa hiçbir şey silinmez.
    fn flush(w: &Work) {
        let (Some(before), Some(now)) = (&w.1, handles()) else { return };
        for h in now.iter().filter(|h| !before.contains(h)) {
            let _ = run(&["tpm2_flushcontext", h], None);
        }
    }

    /// Sahip hiyerarşisinde birincil anahtar: aynı şablonla her zaman aynı anahtar türetilir.
    fn primary(w: &Work) -> kaotik::Result<()> {
        flush(w);
        run(&["tpm2_createprimary", "-C", "o", "-g", "sha256", "-G", "ecc", "-c", &p(w, "primary.ctx"), "-Q"], None)?;
        // Bağlam dosyaya kaydedildi; yüklü kopya yuva tutmasın (sonraki araçlar dosyadan yükler).
        flush(w);
        Ok(())
    }

    fn put(v: &mut Vec<u8>, f: &[u8]) {
        v.extend_from_slice(&(f.len() as u32).to_be_bytes());
        v.extend_from_slice(f);
    }

    pub fn seal(secret: &[u8]) -> kaotik::Result<Vec<u8>> {
        let w = work()?;
        primary(&w)?;
        let (pubf, privf) = (p(&w, "seal.pub"), p(&w, "seal.priv"));
        let res = run(&["tpm2_create", "-C", &p(&w, "primary.ctx"), "-i", "-", "-u", &pubf, "-r", &privf, "-Q"], Some(secret));
        flush(&w);
        res?;
        let mut blob = Vec::new();
        blob.extend_from_slice(MAGIC);
        blob.push(1);
        put(&mut blob, &std::fs::read(&pubf)?);
        put(&mut blob, &std::fs::read(&privf)?);
        // Hemen geri açarak dene: çalışmayan bir anahtar dosyası yazılmasın.
        if &unseal(&blob, None)?[..] != secret {
            return Err(err("sealed key did not round-trip".into()));
        }
        Ok(blob)
    }

    /// TPM yetkisi (ASCII onaltılık, 32 karakter) ve dosya anahtarı için PIN'den türetilen sır.
    fn pin_secret(pin: &str, salt: &[u8], params: kaotik::keystore::KdfParams) -> kaotik::Result<Zeroizing<[u8; 32]>> {
        kaotik::keystore::derive_key(pin, salt, params)
    }

    /// `T`'yi 0600 bir dosyayla alt sürece verir (`tpm2_create` girdide `seek` yapar: boru
    /// olmaz). Dosya çalışma dizinindedir (Linux'ta RAM'deki `/dev/shm`); kesilirse (Ctrl+C) de
    /// silinir.
    struct Feeder {
        path: String,
        slot: Option<usize>,
    }

    impl Feeder {
        fn new(path: &str, secret: &[u8]) -> kaotik::Result<Self> {
            let slot = crate::cleanup::register(std::path::Path::new(path));
            let mut o = std::fs::OpenOptions::new();
            o.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                o.mode(0o600);
            }
            if let Err(e) = o.open(path).and_then(|mut f| f.write_all(secret)) {
                let _ = std::fs::remove_file(path);
                crate::cleanup::release(slot);
                return Err(e.into());
            }
            Ok(Self { path: path.to_owned(), slot })
        }

        fn finish(mut self) {
            let _ = std::fs::remove_file(&self.path);
            crate::cleanup::release(self.slot.take());
        }
    }

    fn tpm_auth(a: &[u8; 32]) -> Zeroizing<Vec<u8>> {
        let k = kaotik::hybrid::derive_subkey(&a[..], b"kaotik-tpm-auth-v1", b"");
        Zeroizing::new(k[..16].iter().flat_map(|b| format!("{b:02x}").into_bytes()).collect())
    }

    fn file_key(t: &[u8], a: Option<&[u8; 32]>) -> Zeroizing<[u8; 32]> {
        let mut ikm = Zeroizing::new(t.to_vec());
        if let Some(a) = a {
            ikm.extend_from_slice(&a[..]);
        }
        kaotik::hybrid::derive_subkey(&ikm, b"kaotik-tpm-file-key-v1", b"")
    }

    /// PCR (ve PIN) politikası: deneme oturumunda özeti `out`'a yazar ya da gerçek oturumu yetkilendirir.
    fn policy(session: &str, mask: u32, pin: bool, out: Option<&str>) -> kaotik::Result<()> {
        let sel = format!("sha256:{}", pcr_list(mask));
        let mut pcr = vec!["tpm2_policypcr", "-S", session, "-l", &sel, "-Q"];
        let mut pw = vec!["tpm2_policypassword", "-S", session, "-Q"];
        if let Some(o) = out {
            if pin { pw.extend(["-L", o]) } else { pcr.extend(["-L", o]) }
        }
        run(&pcr, None)?;
        if pin {
            run(&pw, None)?;
        }
        Ok(())
    }

    /// v2: PIN (`pin`) ve/veya PCR maskesi (`pcrs`) ile mühürler.
    pub fn seal_v2(
        secret: &[u8],
        pin: Option<&str>,
        pcrs: Option<u32>,
        params: kaotik::keystore::KdfParams,
    ) -> kaotik::Result<Vec<u8>> {
        let mut t = Zeroizing::new([0u8; 32]);
        kaotik::crypto::random_bytes(&mut t[..])?;
        let mut salt = [0u8; 32];
        kaotik::crypto::random_bytes(&mut salt)?;
        let a = pin.map(|pin| pin_secret(pin, &salt, params)).transpose()?;
        let flags = if a.is_some() { FLAG_PIN } else { 0 } | if pcrs.is_some() { FLAG_PCR } else { 0 };
        let mask = pcrs.unwrap_or(0);
        let w = work()?;
        primary(&w)?;
        let (pubf, privf, data) = (p(&w, "seal.pub"), p(&w, "seal.priv"), p(&w, "seal.dat"));
        // PIN yoksa `T` tek başına anahtarı açar: stdin'den verilir. PIN varsa stdin yetkiye ayrılır
        // ve `T` 0600 dosyadan bir an okunur: tek başına açmaz, ama anahtar dosyasıyla birlikte PIN'in
        // TPM deneme kilidi olmadan çevrimdışı denenmesine izin verirdi. Bu yüzden Linux'ta RAM'de
        // (`/dev/shm`) durur ve kesintide de silinir.
        let feeder = if a.is_some() { Some(Feeder::new(&data, &t[..])?) } else { None };
        let prim = p(&w, "primary.ctx");
        let input = if a.is_some() { data.as_str() } else { "-" };
        let mut args = vec!["tpm2_create", "-C", &prim, "-i", input, "-u", &pubf, "-r", &privf, "-Q"];
        let pol = p(&w, "policy.dat");
        let trial = p(&w, "trial.ctx");
        let auth = a.as_ref().map(|a| tpm_auth(a));
        let res = (|| -> kaotik::Result<()> {
            if pcrs.is_some() {
                run(&["tpm2_startauthsession", "-S", &trial], None)?;
                let r = policy(&trial, mask, a.is_some(), Some(&pol));
                let _ = run(&["tpm2_flushcontext", &trial], None);
                r?;
                args.extend(["-L", &pol, "-a", "fixedtpm|fixedparent"]);
            }
            if auth.is_some() {
                args.extend(["-p", "file:-"]);
            }
            run(&args, Some(auth.as_deref().map_or(&t[..], |v| &v[..])))?;
            Ok(())
        })();
        if let Some(f) = feeder {
            f.finish();
        }
        flush(&w);
        res?;
        let mut blob = Vec::new();
        blob.extend_from_slice(MAGIC);
        blob.push(2);
        blob.push(flags);
        blob.extend_from_slice(&mask.to_be_bytes());
        blob.extend_from_slice(&salt);
        for v in [params.m_cost_kib, params.t_cost, params.p_cost] {
            blob.extend_from_slice(&v.to_be_bytes());
        }
        put(&mut blob, &std::fs::read(&pubf)?);
        put(&mut blob, &std::fs::read(&privf)?);
        let body = kaotik::hybrid::seal(&file_key(&t[..], a.as_deref()), secret, &blob)?;
        blob.extend_from_slice(&body);
        if &unseal(&blob, pin)?[..] != secret {
            return Err(err("sealed key did not round-trip".into()));
        }
        Ok(blob)
    }

    pub fn unseal(blob: &[u8], pin: Option<&str>) -> kaotik::Result<Zeroizing<Vec<u8>>> {
        let bad = || err("not a TPM-sealed key".into());
        let v2 = blob.get(4) == Some(&2);
        let start = if v2 { V2_FIXED } else { 5 };
        if blob.len() < start {
            return Err(bad());
        }
        let (flags, mask) = if v2 { (blob[5], u32::from_be_bytes(blob[6..10].try_into().expect("4"))) } else { (0, 0) };
        if flags & !(FLAG_PIN | FLAG_PCR) != 0 || (flags & FLAG_PCR != 0) != (mask != 0) || mask >> 24 != 0 {
            return Err(bad());
        }
        let mut rest = &blob[start..];
        let mut take = || -> kaotik::Result<Vec<u8>> {
            let n = u32::from_be_bytes(rest.get(..4).ok_or_else(bad)?.try_into().expect("4")) as usize;
            let f = rest.get(4..4 + n).ok_or_else(bad)?.to_vec();
            rest = &rest[4 + n..];
            Ok(f)
        };
        let (pub_b, priv_b) = (take()?, take()?);
        let body_at = blob.len() - rest.len();
        if !v2 && !rest.is_empty() {
            return Err(bad());
        }
        let a = if flags & FLAG_PIN != 0 {
            let pin = pin.filter(|p| !p.is_empty()).ok_or_else(|| {
                kaotik::Error::Password("This TPM key needs its PIN (--password-file or KAOTIK_PASSWORD)".into())
            })?;
            let num = |i: usize| u32::from_be_bytes(blob[42 + i * 4..46 + i * 4].try_into().expect("4"));
            let params = kaotik::keystore::KdfParams { m_cost_kib: num(0), t_cost: num(1), p_cost: num(2) };
            Some(pin_secret(pin, &blob[10..42], params)?)
        } else {
            None
        };
        let w = work()?;
        let (pubf, privf, ctx) = (p(&w, "seal.pub"), p(&w, "seal.priv"), p(&w, "seal.ctx"));
        std::fs::write(&pubf, pub_b)?;
        std::fs::write(&privf, priv_b)?;
        primary(&w)?;
        let loaded = run(&["tpm2_load", "-C", &p(&w, "primary.ctx"), "-u", &pubf, "-r", &privf, "-c", &ctx, "-Q"], None);
        flush(&w);
        loaded.map_err(|_| err("cannot load the sealed key: not the machine (TPM) it was made on, or the TPM is busy (out of object slots)".into()))?;
        let auth = a.as_ref().map(|a| tpm_auth(a));
        let refused = || {
            err(match (flags & FLAG_PIN != 0, flags & FLAG_PCR != 0) {
                (true, true) => "the TPM refused: wrong PIN, PCR values changed (boot/firmware change) or TPM lockout".into(),
                (true, false) => "the TPM refused the PIN (wrong PIN, or the TPM is in lockout after too many tries)".into(),
                _ => format!("PCR {} changed since sealing (boot/firmware change); restore from the paper backup", pcr_list(mask)),
            })
        };
        let out = if flags & FLAG_PCR != 0 {
            let sess = p(&w, "policy.ctx");
            let r = (|| -> kaotik::Result<Zeroizing<Vec<u8>>> {
                run(&["tpm2_startauthsession", "--policy-session", "-S", &sess], None)?;
                policy(&sess, mask, a.is_some(), None)?;
                let pw = if auth.is_some() { format!("session:{sess}+file:-") } else { format!("session:{sess}") };
                run(&["tpm2_unseal", "-c", &ctx, "-p", &pw], auth.as_deref().map(|v| &v[..])).map_err(|_| refused())
            })();
            let _ = run(&["tpm2_flushcontext", &sess], None);
            r
        } else if let Some(auth) = &auth {
            run(&["tpm2_unseal", "-c", &ctx, "-p", "file:-"], Some(&auth[..])).map_err(|_| refused())
        } else {
            run(&["tpm2_unseal", "-c", &ctx], None)
        };
        flush(&w);
        let out = out?;
        if !v2 {
            return Ok(out);
        }
        let key = file_key(&out[..], a.as_deref());
        kaotik::hybrid::open(&key, &blob[body_at..], &blob[..body_at]).map_err(|_| err("the key file is corrupted".into()))
    }
}

/// YubiKey HMAC-SHA1 challenge-response ile anahtar kilidi (KeePassXC'deki yöntem).
///
/// Dosya: `"KYBK" || 1 || yuva || parola_da_gerekli(1) || challenge(32) || KKEY`. Yanıt
/// (160 bit) YubiKey içindeki ve **dışarı hiç çıkmayan** HMAC anahtarıyla hesaplanır; KKEY kilidinin
/// parolası bu yanıttan (ve istenirse ayrıca kullanıcı parolasından) oluşur. Fiziksel anahtar
/// olmadan dosya açılamaz; çalınan dosya 2^160 yanıt uzayında kaba kuvvete açık değildir.
mod yubikey {
    use super::env_password;
    use zeroize::Zeroizing;

    const MAGIC: &[u8; 4] = b"KYBK";
    const HDR: usize = 4 + 1 + 1 + 1 + 32;

    pub fn is_locked(b: &[u8]) -> bool {
        b.len() > HDR && &b[..4] == MAGIC
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// `ykman otp calculate <yuva> <challenge>` → 20 baytlık yanıt. Kabuk kullanılmaz.
    fn respond(slot: u8, challenge: &[u8; 32]) -> kaotik::Result<Zeroizing<Vec<u8>>> {
        let err = |m: String| kaotik::Error::Format(format!("YubiKey: {m}"));
        if slot != 1 && slot != 2 {
            return Err(err("slot must be 1 or 2".into()));
        }
        let prog = std::env::var("KAOTIK_YKMAN").unwrap_or_else(|_| "ykman".into());
        eprintln!("YubiKey: touch the key if it blinks...");
        let out = std::process::Command::new(&prog)
            .args(["otp", "calculate", &slot.to_string(), &hex(challenge)])
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| err(format!("cannot run {prog}: {e} (install YubiKey Manager)")))?;
        if !out.status.success() {
            return Err(err(format!("{prog} failed: {}", String::from_utf8_lossy(&out.stderr).trim())));
        }
        let text = Zeroizing::new(String::from_utf8_lossy(&out.stdout).trim().to_ascii_lowercase());
        if text.len() != 40 || !text.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(err("unexpected response (is the slot configured for HMAC-SHA1 challenge-response?)".into()));
        }
        let v = (0..20).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16)).collect::<Result<Vec<_>, _>>();
        Ok(Zeroizing::new(v.map_err(|_| err("bad response".into()))?))
    }

    fn key_password(resp: &[u8], user: Option<&str>) -> Zeroizing<String> {
        let mut s = Zeroizing::new(format!("kaotik-yubikey-v1:{}", hex(resp)));
        if let Some(u) = user {
            s.push(':');
            s.push_str(u);
        }
        s
    }

    fn user_password() -> Option<Zeroizing<String>> {
        env_password().filter(|s| !s.is_empty()).map(Zeroizing::new)
    }

    pub fn lock(slot: u8, secret: &[u8]) -> kaotik::Result<Vec<u8>> {
        let mut challenge = [0u8; 32];
        kaotik::crypto::random_bytes(&mut challenge)?;
        let resp = respond(slot, &challenge)?;
        let user = user_password();
        if let Some(u) = &user {
            kaotik::validate_password(u)?;
        }
        let pw = key_password(&resp, user.as_deref().map(|s| s.as_str()));
        let mut out = Vec::with_capacity(HDR + secret.len() + 128);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&[1, slot, user.is_some() as u8]);
        out.extend_from_slice(&challenge);
        out.extend_from_slice(&kaotik::keystore::lock(&pw, secret, kaotik::keystore::KdfParams::default())?);
        Ok(out)
    }

    pub fn unlock(b: &[u8]) -> kaotik::Result<Zeroizing<Vec<u8>>> {
        if !is_locked(b) || b[4] != 1 || b[6] > 1 {
            return Err(kaotik::Error::Format("Not a YubiKey-bound key file".into()));
        }
        let mut challenge = [0u8; 32];
        challenge.copy_from_slice(&b[7..HDR]);
        let resp = respond(b[5], &challenge)?;
        let user = if b[6] == 1 {
            Some(user_password().ok_or_else(|| kaotik::Error::Password("This key also needs its password (--password-file or KAOTIK_PASSWORD)".into()))?)
        } else {
            None
        };
        let pw = key_password(&resp, user.as_deref().map(|s| s.as_str()));
        kaotik::keystore::unlock(&pw, &b[HDR..])
    }
}

/// "K/N" → (k, n)
fn parse_split(spec: &str) -> kaotik::Result<(u8, u8)> {
    let bad = || kaotik::Error::Format("--split must look like K/N, e.g. 3/5 (2 <= K <= N <= 255)".into());
    let (k, n) = spec.split_once('/').ok_or_else(bad)?;
    let k: u8 = k.trim().parse().map_err(|_| bad())?;
    let n: u8 = n.trim().parse().map_err(|_| bad())?;
    if k < 2 || n < k {
        return Err(bad());
    }
    Ok((k, n))
}

/// Payları <önek>.share1..N olarak (0600, üzerine yazmadan) yazar.
fn write_shares(km: &kaotik::keyfile::KeyMaterial, spec: &str, prefix: &str) -> kaotik::Result<()> {
    let (k, n) = parse_split(spec)?;
    let paths: Vec<String> = (1..=n).map(|i| format!("{prefix}.share{i}")).collect();
    if let Some(p) = paths.iter().find(|p| std::path::Path::new(p).exists()) {
        return Err(kaotik::Error::Format(format!("{p} already exists; refusing to overwrite")));
    }
    let shares = kaotik::keyfile::split_key(km, k, n)?;
    for (i, (path, share)) in paths.iter().zip(&shares).enumerate() {
        // Eksik pay kümesi bırakılmaz: biri yazılamazsa bu çağrının yazdıkları da silinir.
        if let Err(e) = write_new_private(path, share) {
            for p in &paths[..i] {
                let _ = std::fs::remove_file(p);
            }
            return Err(e.into());
        }
    }
    eprintln!("{n} shares written ({prefix}.share1..{n}); any {k} of them recover the key, fewer reveal nothing.");
    Ok(())
}

fn load_shares(paths: &[String]) -> kaotik::Result<kaotik::keyfile::KeyMaterial> {
    let data = paths.iter().map(|p| kaotik::memlock::Locked::read_file(p)).collect::<io::Result<Vec<_>>>()?;
    let refs: Vec<&[u8]> = data.iter().map(|d| &d[..]).collect();
    kaotik::keyfile::combine_key(&refs)
}

/// Hedefle aynı dizinde 0600 geçici dosya; `commit` ile atomik olarak hedefe taşınır,
/// aksi halde silinir (Unix'te sonlandırıcı sinyallerde, Windows'ta Ctrl+C / konsol kapatmada da). Akışlı çözmede
/// doğrulanmamış/yarım düz metin diskte kalmaz; SIGKILL ya da elektrik kesintisi bunun dışındadır.
struct AtomicOutput {
    slot: Option<usize>,
    tmp: PathBuf,
    target: PathBuf,
    done: bool,
}

impl AtomicOutput {
    fn create(target: &str) -> io::Result<(Self, File)> {
        if target == "-" {
            return Err(io::Error::other("this command cannot write to stdout; give -o <file>"));
        }
        let mut target = PathBuf::from(target);
        // Sembolik bağ: gösterdiği dosya güncellenir (bağın kendisi düz dosyaya dönüşmez).
        if std::fs::symlink_metadata(&target).is_ok_and(|m| m.file_type().is_symlink()) {
            target = std::fs::canonicalize(&target)
                .map_err(|e| io::Error::new(e.kind(), format!("{}: broken symbolic link", target.display())))?;
        }
        // Aygıt / FIFO / soket: `rename` onu dosyayla değiştirirdi (root ile `/dev/null` dahil).
        if std::fs::metadata(&target).is_ok_and(|m| !m.is_file() && !m.is_dir()) || is_windows_device(&target) {
            return Err(io::Error::other(format!("{} is not a regular file", target.display())));
        }
        // `rename` hedefin yazma iznine bakmaz: salt okunur dosya da sessizce değişirdi.
        if target.is_file() && !writable(&target) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{}: permission denied", target.display())));
        }
        let dir = target.parent().filter(|d| !d.as_os_str().is_empty()).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
        let mut rnd = [0u8; 8];
        kaotik::crypto::random_bytes(&mut rnd).map_err(|e| io::Error::other(e.to_string()))?;
        let tmp = dir.join(format!(".{}.kaotik-tmp", u64::from_le_bytes(rnd)));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let guard = Self { slot: cleanup::register(&tmp), tmp, target, done: false };
        let f = opts.open(&guard.tmp)?;
        Ok((guard, f))
    }

    fn commit(mut self, f: io::BufWriter<File>) -> io::Result<()> {
        let f = f.into_inner().map_err(|e| e.into_error())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&self.tmp, &self.target)?;
        self.done = true;
        sync_parent(&self.target);
        Ok(())
    }
}

/// Yazma izni (Unix: gerçek kullanıcıyla `access(W_OK)`, root için her zaman evet).
fn writable(p: &std::path::Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        std::ffi::CString::new(p.as_os_str().as_bytes())
            // SAFETY: geçerli, NUL ile biten yol.
            .is_ok_and(|c| unsafe { libc::access(c.as_ptr(), libc::W_OK) } == 0)
    }
    #[cfg(not(unix))]
    std::fs::metadata(p).is_ok_and(|m| !m.permissions().readonly())
}

/// Windows'un ayrılmış aygıt adları (`NUL`, `CON`, `COM1.txt` …): her klasörde aygıtı gösterir.
fn is_windows_device(p: &std::path::Path) -> bool {
    cfg!(windows) && p.file_name().and_then(|n| n.to_str()).is_some_and(kaotik::archive::is_windows_device_name)
}

/// İki yol aynı dosyayı mı gösteriyor (ikisi de varsa)? Unix'te aygıt + inode: sabit bağ da yakalanır.
fn same_file(a: &str, b: &str) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(a).is_ok_and(|a| std::fs::metadata(b).is_ok_and(|b| (a.dev(), a.ino()) == (b.dev(), b.ino())))
    }
    #[cfg(not(unix))]
    std::fs::canonicalize(a).is_ok_and(|a| std::fs::canonicalize(b).is_ok_and(|b| a == b))
}

impl AtomicOutput {
    /// Çıktı bir klasör arşiviyse (doğrulanmış üst bilgi) geçici dosyadan klasöre açar; değilse
    /// normal `commit`. Açma, şifre çözme ve tüm doğrulamalar **bittikten sonra** yapılır.
    fn commit_maybe_dir(self, f: io::BufWriter<File>, meta: Option<&[u8]>) -> kaotik::Result<()> {
        if meta != Some(kaotik::archive::DIR_META) {
            return Ok(self.commit(f)?);
        }
        let f = f.into_inner().map_err(|e| e.into_error())?;
        drop(f);
        let target = self.target.to_string_lossy().into_owned();
        extract_dir_to(io::BufReader::new(File::open(&self.tmp)?), &target)
        // `self` düşerken düz metin arşiv (geçici dosya) silinir.
    }
}

/// Açılan klasörün içeriğini diske indirir (tek dosya çıktısındaki `fsync`'in karşılığı). Çok küçük
/// dosyalı arşivlerde dosya başına `fsync` dakikalar sürebilir: dosya sistemi tek çağrıyla eşitlenir.
fn sync_tree(dir: &std::path::Path) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let d = File::open(dir)?;
        // SAFETY: `d` bu çağrı boyunca açık olan geçerli bir tanımlayıcıdır.
        if unsafe { libc::syncfs(d.as_raw_fd()) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = dir;
    Ok(())
}

/// Arşivi önce gizli bir ara klasöre açar, başarıda hedef ada taşır (yarım klasör bırakmaz).
fn extract_dir_to<R: Read>(r: R, target: &str) -> kaotik::Result<()> {
    let t = std::path::Path::new(target);
    if t.exists() {
        return Err(kaotik::Error::Format(format!("{target} already exists; refusing to overwrite")));
    }
    let dir = t.parent().filter(|d| !d.as_os_str().is_empty()).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    let mut rnd = [0u8; 8];
    kaotik::crypto::random_bytes(&mut rnd)?;
    let staging = dir.join(format!(".{}.kaotik-dir", u64::from_le_bytes(rnd)));
    let _deferred = cleanup::defer_signals();
    let (dirs, files) = kaotik::archive::extract(r, &staging)?;
    if let Err(e) = sync_tree(&staging).and_then(|()| std::fs::rename(&staging, t)) {
        let _ = std::fs::remove_dir_all(&staging);
        return Err(e.into());
    }
    sync_parent(t);
    eprintln!("Folder restored: {target} ({files} files, {dirs} folders)");
    Ok(())
}

/// Okunacak girdi ve (klasörse) çerçeve üst bilgisi.
type Input = (Box<dyn Read + Send>, Option<Vec<u8>>);

/// Büyük dosyalarda (≥ 16 MiB, stderr bir terminalse) stderr'e ilerleme çubuğu çizen okuyucu.
/// `KAOTIK_NO_PROGRESS` ortam değişkeni kapatır. Konum, okunan/atlanan bayt üzerinden izlenir.
struct Progress<R> {
    inner: R,
    pos: u64,
    total: u64,
    start: std::time::Instant,
    last: std::time::Instant,
    shown: bool,
}

impl<R> Progress<R> {
    fn new(inner: R, total: u64) -> Self {
        use std::io::IsTerminal;
        let on = total >= 16 << 20 && io::stderr().is_terminal() && std::env::var_os("KAOTIK_NO_PROGRESS").is_none();
        let now = std::time::Instant::now();
        Self { inner, pos: 0, total: if on { total } else { 0 }, start: now, last: now, shown: false }
    }

    fn draw(&mut self) {
        if self.total == 0 || self.last.elapsed().as_millis() < 200 {
            return;
        }
        self.last = std::time::Instant::now();
        let frac = (self.pos as f64 / self.total as f64).min(1.0);
        let filled = (frac * 30.0) as usize;
        let mbs = self.pos as f64 / 1048576.0 / self.start.elapsed().as_secs_f64().max(1e-3);
        eprint!("\r[{}{}] {:5.1}%  {:.0} MiB/s ", "#".repeat(filled), "-".repeat(30 - filled), frac * 100.0, mbs);
        self.shown = true;
    }
}

impl<R> Drop for Progress<R> {
    fn drop(&mut self) {
        if self.shown {
            eprint!("\r{}\r", " ".repeat(60));
        }
    }
}

impl<R: Read> Read for Progress<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.pos += n as u64;
        self.draw();
        Ok(n)
    }
}

impl<R: Seek> Seek for Progress<R> {
    fn seek(&mut self, to: io::SeekFrom) -> io::Result<u64> {
        self.pos = self.inner.seek(to)?;
        Ok(self.pos)
    }
}

/// Dosyayı ilerleme göstergesiyle açar.
fn open_with_progress(path: &str) -> kaotik::Result<Progress<File>> {
    let f = File::open(path)?;
    let len = f.metadata()?.len();
    Ok(Progress::new(f, len))
}

/// Girdi: dosya ya da klasör (klasör → şifreli arşiv akışı + üst bilgi).
fn open_input(path: &str) -> kaotik::Result<Input> {
    if path != "-" && std::path::Path::new(path).is_dir() {
        let r = kaotik::archive::DirReader::new(std::path::Path::new(path))?;
        return Ok((Box::new(io::BufReader::with_capacity(1 << 20, r)), Some(kaotik::archive::DIR_META.to_vec())));
    }
    let f: Box<dyn Read + Send> = if path == "-" { Box::new(io::stdin()) } else { Box::new(open_with_progress(path)?) };
    Ok((Box::new(io::BufReader::with_capacity(1 << 20, f)), None))
}

impl Drop for AtomicOutput {
    fn drop(&mut self) {
        if !self.done {
            let _ = std::fs::remove_file(&self.tmp);
        }
        cleanup::release(self.slot);
    }
}

#[cfg(feature = "keyring")]
fn keyring_store(name: &str, secret: &[u8]) -> kaotik::Result<()> {
    // Dosyalarda olduğu gibi: var olan anahtarın üstüne yazılmaz (onunla açılan her şey kaybolurdu).
    if kaotik::keystore::os::exists("kaotik", name)? {
        return Err(kaotik::Error::Format(format!(
            "Refusing to overwrite the existing keyring entry {name:?}; choose another name"
        )));
    }
    kaotik::keystore::os::store("kaotik", name, secret)
}
#[cfg(not(feature = "keyring"))]
fn keyring_store(_: &str, _: &[u8]) -> kaotik::Result<()> {
    Err(kaotik::Error::Format("Built without keyring support: cargo build --features keyring".into()))
}
#[cfg(feature = "keyring")]
fn keyring_load(name: &str) -> kaotik::Result<Zeroizing<Vec<u8>>> {
    kaotik::keystore::os::load("kaotik", name)
}
#[cfg(not(feature = "keyring"))]
fn keyring_load(_: &str) -> kaotik::Result<Zeroizing<Vec<u8>>> {
    Err(kaotik::Error::Format("Built without keyring support: cargo build --features keyring".into()))
}

fn get_password(env_pass: Option<String>, arg_pass: Option<String>) -> kaotik::Result<String> {
    password_from(env_pass, arg_pass, PASSWORD_ENV, "--password", "Missing --password-file, KAOTIK_PASSWORD or --password")
}

/// `--password` seçeneği olmayan komutlar (anahtar kilitleme) için.
fn get_key_password() -> kaotik::Result<String> {
    password_from(env_password(), None, PASSWORD_ENV, "", "Missing --password-file or KAOTIK_PASSWORD")
}

/// Ortam değişkeni önceliklidir; seçenek yalnızca o yoksa kullanılır.
fn password_from(env: Option<String>, arg: Option<String>, var: &str, flag: &str, missing: &str) -> kaotik::Result<String> {
    if let Some(pwd) = env.filter(|s| !s.is_empty()) {
        return Ok(pwd);
    }
    let pwd = arg.ok_or_else(|| kaotik::Error::Format(missing.into()))?;
    if var == PASSWORD_ENV {
        eprintln!("Warning: {flag} on command line may be visible. Prefer --password-file or {var}.");
    } else {
        eprintln!("Warning: {flag} on command line may be visible. Prefer {var}.");
    }
    Ok(pwd)
}

/// Süreç sertleştirme (anahtarlar ve düz metin bellekteyken):
/// - Çekirdek dökümü (core dump) kapalı: çöken süreçte bellek diske yazılmaz.
/// - Linux: "dumpable" bayrağı kapalı → aynı kullanıcının diğer süreçleri `ptrace` ya da
///   `/proc/<pid>/mem` ile belleği okuyamaz (root hariç).
///
/// Bellek kilitleme (`mlockall`) bilerek yok: büyük dosyalarda `RLIMIT_MEMLOCK` aşılınca
/// ayırmalar başarısız olur. Takas alanı (swap) için işletim sisteminde şifreli swap önerilir.
fn harden_process() {
    #[cfg(unix)]
    {
        let none = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: yalnızca bu sürecin kendi limitini düşürür; `none` geçerli bir yerel yapıdır.
        unsafe {
            libc::setrlimit(libc::RLIMIT_CORE, &none);
        }
        // Çıktı kapanmış bir boruya giderse (`kaotik info x | head -1`) panik mesajı yerine olağan
        // Unix davranışı: süreç sessizce sonlanır. Dosya çıktıları geçici dosyaya yazılıp atomik
        // olarak yerine konduğu için yarım dosya kalmaz; core dump zaten kapalıdır.
        // SAFETY: yalnızca bu sürecin SIGPIPE eylemini varsayılana döndürür.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }
    }
    cleanup::install();
    #[cfg(target_os = "linux")]
    // SAFETY: argümanları tam sayı olan, yalnızca bu sürecin bir bayrağını değiştiren çağrı.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
    // macOS: hata ayıklayıcı iliştirmeyi (ve onunla bellek okumayı) reddet.
    #[cfg(target_os = "macos")]
    // SAFETY: PT_DENY_ATTACH yalnızca bu süreci etkiler; işaretçi argümanı kullanılmaz.
    unsafe {
        const PT_DENY_ATTACH: libc::c_int = 31;
        libc::ptrace(PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
    }
    #[cfg(windows)]
    windows_hardening();
}

/// Windows: çökme dökümü / hata raporu yok, DLL yerleştirmeye ve kod enjeksiyonuna karşı süreç
/// azaltma (mitigation) politikaları. Her adım en iyi çabadır (eski Windows sürümünde başarısız olabilir).
#[cfg(windows)]
fn windows_hardening() {
    use windows_sys::Win32::System::Diagnostics::Debug::{
        SetErrorMode, SetUnhandledExceptionFilter, EXCEPTION_POINTERS, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX,
    };
    use windows_sys::Win32::System::ErrorReporting::{WerSetFlags, WER_FAULT_REPORTING_NO_UI};
    use windows_sys::Win32::System::LibraryLoader::{SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32};
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, ProcessDynamicCodePolicy, ProcessExtensionPointDisablePolicy, ProcessImageLoadPolicy,
        ProcessStrictHandleCheckPolicy, SetProcessMitigationPolicy, TerminateProcess,
    };

    /// Yakalanmamış istisnada süreç hemen sonlanır: Windows Hata Raporlama (WER) devreye girip
    /// bellek dökümü (anahtarlarla birlikte) toplayamaz.
    unsafe extern "system" fn die(_: *const EXCEPTION_POINTERS) -> i32 {
        // SAFETY: kendi sürecini sonlandırır.
        unsafe { TerminateProcess(GetCurrentProcess(), 3) };
        1
    }
    // SAFETY: bu çağrılar yalnızca bu sürecin ayarlarını değiştirir; tamponlar yerel, boyutları doğrudur.
    unsafe {
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        WerSetFlags(WER_FAULT_REPORTING_NO_UI);
        SetUnhandledExceptionFilter(Some(die));
        // DLL'ler yalnızca System32'den: çalışma dizinine bırakılmış sahte DLL yüklenmez.
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
        // Politika yapılarının hepsi tek bir 32 bitlik bayrak alanıdır.
        let set = |policy, flags: u32| {
            SetProcessMitigationPolicy(policy, (&flags as *const u32).cast(), std::mem::size_of::<u32>());
        };
        set(ProcessDynamicCodePolicy, 1); // ProhibitDynamicCode: çalışma anında kod üretimi/enjeksiyonu yok
        set(ProcessExtensionPointDisablePolicy, 1); // AppInit DLL'leri vb. eski uzantı noktaları kapalı
        set(ProcessImageLoadPolicy, 0b111); // uzak ağ / düşük bütünlüklü görüntü yok, System32 öncelikli
        set(ProcessStrictHandleCheckPolicy, 0b11); // geçersiz tanıtıcı kullanımı → anında istisna
    }
}

/// Anahtar kutusu Argon2id profili: varsayılan (256 MiB, 4 geçiş) ya da `--strong-kdf` (2 GiB).
fn lock_params(strong: bool) -> kaotik::keystore::KdfParams {
    if strong { kaotik::keystore::KdfParams::strong() } else { kaotik::keystore::KdfParams::default() }
}

/// Parola kaynağı: `--password-file` ya da `KAOTIK_PASSWORD`. Ortam değişkeni açılışta bir kez
/// okunur; ardından ortam bloğundaki `KAOTIK_PASSWORD=<parola>` girdisi (ad dahil) sıfırlanır ve
/// değişken silinir. Böylece parola süreç ömrü boyunca ortam bloğunda (bellek dökümü,
/// `/proc/<pid>/environ`) kalmaz, parolalı çalıştırıldığı bile görünmez, alt süreçlere geçmez.
/// Aynısı `KAOTIK_DECOY_PASSWORD`, `KAOTIK_HIDDEN_PASSWORD` ve `KAOTIK_NEW_PASSWORD` için de yapılır.
/// Boş değer verilmemiş sayılır; UTF-8 olmayan değer açıkça hata verir.
static ENV_PASSWORD: std::sync::OnceLock<Option<Zeroizing<String>>> = std::sync::OnceLock::new();

/// Açılışta alınan öteki parola değişkenleri (ad, değer).
static ENV_SECRETS: std::sync::OnceLock<Vec<(&'static str, EnvValue)>> = std::sync::OnceLock::new();

type EnvValue = Result<Option<Zeroizing<String>>, String>;

const SECRET_ENVS: [(&str, &std::ffi::CStr); 3] = [
    ("KAOTIK_DECOY_PASSWORD", c"KAOTIK_DECOY_PASSWORD"),
    ("KAOTIK_HIDDEN_PASSWORD", c"KAOTIK_HIDDEN_PASSWORD"),
    ("KAOTIK_NEW_PASSWORD", c"KAOTIK_NEW_PASSWORD"),
];

/// Açılışta alınmış parola değişkeni (`SECRET_ENVS`'tekilerden biri).
fn env_secret(var: &str) -> kaotik::Result<Option<String>> {
    match ENV_SECRETS.get().and_then(|v| v.iter().find(|(n, _)| *n == var)).map(|(_, v)| v) {
        Some(Ok(v)) => Ok(v.as_deref().map(|p| p.as_str().to_owned())),
        Some(Err(m)) => Err(kaotik::Error::Password(m.clone())),
        None => Ok(None),
    }
}

fn take_env_password() -> EnvValue {
    let pw = take_env(PASSWORD_ENV, c"KAOTIK_PASSWORD");
    let others = SECRET_ENVS.iter().map(|&(n, c)| (n, take_env(n, c))).collect();
    let _ = ENV_SECRETS.set(others);
    pw
}

fn take_env(var: &str, cvar: &std::ffi::CStr) -> EnvValue {
    let pw = match std::env::var(var) {
        Ok(v) if v.is_empty() => None,
        Ok(v) => Some(Zeroizing::new(v)),
        Err(std::env::VarError::NotPresent) => None,
        Err(std::env::VarError::NotUnicode(_)) => {
            std::env::remove_var(var);
            return Err(format!("{var} is not valid UTF-8"));
        }
    };
    #[cfg(unix)]
    let entry = {
        let name = [var.as_bytes(), b"="].concat();
        // SAFETY: tek iş parçacıklı açılışta çağrılır. getenv'in döndürdüğü değer, ortam bloğunda
        // "AD=DEĞER" biçimli, NUL ile biten tek bir dizgenin içini gösterir; ad hemen öncesindedir
        // (yine de bayt bayt doğrulanır).
        unsafe {
            let p = libc::getenv(cvar.as_ptr());
            if p.is_null() {
                None
            } else {
                let start = p.sub(name.len());
                let named = std::slice::from_raw_parts(start.cast::<u8>(), name.len()) == &name[..];
                let (from, len) = if named { (start, name.len() + libc::strlen(p)) } else { (p, libc::strlen(p)) };
                Some((from, len))
            }
        }
    };
    #[cfg(not(unix))]
    let _ = cvar;
    // Önce girdiyi ortam tablosundan çıkar (tek iş parçacıklı açılış), sonra baytlarını sıfırla:
    // tabloda boş bir girdi kalmaz.
    std::env::remove_var(var);
    #[cfg(unix)]
    if let Some((from, len)) = entry {
        // SAFETY: unsetenv yalnızca tablodaki işaretçiyi kaldırır; dizgenin belleği yerinde ve
        // yazılabilir kalır (ilk ortam bloğu ya da setenv ayırması).
        unsafe { std::ptr::write_bytes(from, 0, len) };
    }
    Ok(pw)
}

/// `--password-file`: parolayı dosyadan okur (kilitli bellekte). Sondaki tek satır sonu atılır.
fn read_password_file(path: &str) -> kaotik::Result<Zeroizing<String>> {
    let raw = kaotik::memlock::Locked::read_file(path)?;
    let mut b: &[u8] = &raw;
    if let Some(r) = b.strip_suffix(b"\n") {
        b = r.strip_suffix(b"\r").unwrap_or(r);
    }
    let s = std::str::from_utf8(b).map_err(|_| kaotik::Error::Password("Password file is not valid UTF-8".into()))?;
    if s.is_empty() {
        return Err(kaotik::Error::Password("Password file is empty".into()));
    }
    Ok(Zeroizing::new(s.to_owned()))
}

fn env_password() -> Option<String> {
    ENV_PASSWORD.get().and_then(|p| p.as_ref()).map(|p| String::clone(p))
}

fn main() {
    harden_process();
    let env_pw = take_env_password();
    let result = run(env_pw).and_then(|()| {
        let flushed = io::stdout().flush();
        Ok(STDOUT_ERROR.get().map_or(flushed, |e| Err(io::Error::new(e.kind(), format!("stdout: {e}"))))?)
    });
    if let Err(e) = result {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }
}

fn run(env_pw: EnvValue) -> kaotik::Result<()> {
    let cli = Cli::parse();
    let env_pw = env_pw.map_err(kaotik::Error::Password)?;
    let pw = match (&cli.password_file, env_pw) {
        (Some(_), Some(_)) => {
            return Err(kaotik::Error::Format("Use either --password-file or KAOTIK_PASSWORD, not both".into()))
        }
        (Some(path), None) => Some(read_password_file(path)?),
        (None, env) => env,
    };
    let _ = ENV_PASSWORD.set(pw);
    // Bilinen-cevap testleri (~10–40 ms): bozuk ikili / donanım hatası şifrelemeyi sessizce bozamaz.
    kaotik::selftest::run()?;
    let state_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let post_repair = match &cli.command {
        Commands::Encrypt { output, repair: Some(p), .. } | Commands::Seal { output, repair: Some(p), .. } => {
            Some((output.clone(), *p))
        }
        _ => None,
    };
    // Onarım verisi istenmeden yazılan çıktının yanındaki eski `.krep` önceki dosyayı anlatır:
    // `repair-fix` onunla yeni dosyayı eski içeriğe döndürebilirdi. Başarılı yazımdan sonra silinir.
    // `rekey` gövdeyi değiştirmediğinden özellikle tehlikelidir: yalnızca başlığı "onarmak" çıkarılan
    // alıcıyı geri getirir, yenisini dışarıda bırakırdı.
    let stale_repair = match &cli.command {
        Commands::Encrypt { output, repair: None, .. }
        | Commands::Seal { output, repair: None, .. }
        | Commands::Rekey { output, .. }
        | Commands::Migrate { output, .. }
        | Commands::TimelockLock { output, .. }
        | Commands::PlausibleCreate { output, .. }
        | Commands::ChaffPack { output, .. }
        | Commands::SealSwitch { output, .. }
            if output != "-" =>
        {
            Some(format!("{output}.krep"))
        }
        _ => None,
    };
    if post_repair.as_ref().is_some_and(|(out, _)| out == "-") {
        return Err(kaotik::Error::Format("--repair needs a file output".into()));
    }
    let result = dispatch(cli, &state_dir);
    if let (Ok(()), Some((out, pct))) = (&result, post_repair) {
        make_repair(&out, pct, None)?;
    }
    if let (Ok(()), Some(krep)) = (&result, stale_repair) {
        if std::fs::symlink_metadata(&krep).is_ok_and(|m| m.is_file()) {
            std::fs::remove_file(&krep)?;
            eprintln!("Removed {krep}: it was repair data for the previous file");
        }
    }
    result
}

fn make_repair(input: &str, pct: u8, output: Option<String>) -> kaotik::Result<()> {
    let mut f = File::open(input)?;
    // Onarım verisi dosyanın doğrusal birleşimidir: küçük dosyada içeriğin kendisi olur. Düz gizli
    // anahtar ve paylar için yazılmaz (parolalı / TPM / YubiKey anahtar dosyaları zaten şifrelidir).
    let mut magic = Vec::with_capacity(4);
    (&f).take(4).read_to_end(&mut magic)?;
    if [b"KPQS", b"KSHR", b"KSGS"].iter().any(|m| magic == *m) {
        return Err(kaotik::Error::Format(format!(
            "{input} is an unprotected secret key or share; repair data would contain it in the clear"
        )));
    }
    f.seek(io::SeekFrom::Start(0))?;
    let len = f.metadata()?.len();
    let out = output.unwrap_or_else(|| format!("{input}.krep"));
    let (guard, o) = AtomicOutput::create(&out)?;
    let mut w = io::BufWriter::new(o);
    kaotik::repair::create(io::BufReader::new(f), len, pct, &mut w)?;
    guard.commit(w)?;
    eprintln!("Repair data: {out} ({pct}%; keep it next to the file)");
    Ok(())
}

/// `--mutating`: çıktıyı kullanılan tohumla geçmişe yazar, sonra durumu ilerletir (bu sırayla: yarıda
/// kalırsa yazılmış hiçbir dosyanın tohumu kaybolmaz).
fn advance_mutation(state_dir: &std::path::Path, output: &str, seed: Option<&[u8; 32]>) -> kaotik::Result<()> {
    cli_ext::record_mutation(state_dir, File::open(output)?, seed)
        .and_then(|digest| cli_ext::update_mutation_seed(state_dir, &digest))
        .map_err(|e| kaotik::Error::Format(format!("{output} was written, but its mutation state could not be saved: {e}")))
}

fn dispatch(cli: Cli, state_dir: &std::path::Path) -> kaotik::Result<()> {
    let state_dir = state_dir.to_path_buf();
    match cli.command {
        Commands::Encrypt {
            input,
            output,
            password,
            strong_kdf,
            mode,
            key_out,
            gps,
            time_slot,
            mutating,
            not_after_unix,
            emergency_key,
            entropy_poison,
            polymorphic,
            quantum_canary,
            sign_with,
            repair: _,
            size_class,
        } => {
            let size_class = parse_size_class(size_class.as_deref())?;
            if size_class.is_some() && mode.to_lowercase() != "kaotik" {
                return Err(kaotik::Error::Format("--size-class works with kaotik mode (or seal)".into()));
            }
            if strong_kdf && mode.to_lowercase() != "kaotik" {
                return Err(kaotik::Error::Format("--strong-kdf works with kaotik mode".into()));
            }
            // Ek katmanlar parolayı standart Argon2id profiliyle sınar: güçlü profili boşa çıkarırdı.
            if strong_kdf && (quantum_canary || entropy_poison || polymorphic) {
                return Err(kaotik::Error::Format(
                    "--strong-kdf cannot be combined with --quantum-canary, --entropy-poison or --polymorphic \
                     (their outer layer would test the password at the standard cost)"
                        .into(),
                ));
            }
            if key_out.is_some() && mode.to_lowercase() != "kyber" {
                return Err(kaotik::Error::Format("--key-out works with kyber mode only".into()));
            }
            if emergency_key.is_some() && not_after_unix.is_none() {
                return Err(kaotik::Error::Format("--emergency-key needs --not-after-unix".into()));
            }
            let signer = match &sign_with {
                Some(_) if mode.to_lowercase() != "kaotik" => {
                    return Err(kaotik::Error::Format("--sign-with works with kaotik mode only".into()))
                }
                Some(p) => Some(load_signing_key(p)?),
                None => None,
            };
            let (mut input_reader, meta) = open_input(&input)?;
            if meta.is_some() && mode.to_lowercase() != "kaotik" {
                return Err(kaotik::Error::Format("Folders can be encrypted in kaotik mode (or with seal)".into()));
            }
            let frame_opts = || kaotik::frame::FrameOptions {
                signer: signer.as_ref(),
                pad: true,
                meta: meta.clone(),
                ctx: Vec::new(),
                pad_to: None,
                size_class,
            };
            let env_pass = env_password();
            let mut pwd = Zeroizing::new(get_password(env_pass, password)?);
            // Güç kontrolü ham parola üzerinde: bağlam soneki (|CTX:...) gücü yapay olarak şişirir.
            if let Err(e) = kaotik::validate_password(&pwd) {
                pwd.zeroize();
                return Err(e);
            }
            let mutation_seed = if mutating {
                cli_ext::read_mutation_seed(&state_dir)
            } else {
                None
            };
            let mut ctx_pwd = Zeroizing::new(cli_ext::derive_context_password(
                &pwd,
                gps.as_deref(),
                time_slot.as_deref(),
                mutation_seed.as_ref(),
            ));

            // Hızlı yol: ek katman yoksa dosyadan dosyaya akış (sabit bellek, atomik çıktı).
            let has_layers = quantum_canary || entropy_poison || polymorphic || not_after_unix.is_some();
            if !has_layers && output != "-" {
                let result = (|| -> kaotik::Result<()> {
                    let reader = input_reader;
                    let (guard, f) = AtomicOutput::create(&output)?;
                    let mut w = io::BufWriter::with_capacity(1 << 20, f);
                    let mut new_key = None;
                    match mode.to_lowercase().as_str() {
                        "kaotik" if strong_kdf => kaotik::encrypt_kaotik_strong(reader, &mut w, &ctx_pwd, frame_opts())?,
                        "kaotik" => kaotik::encrypt_kaotik_with(reader, &mut w, &ctx_pwd, frame_opts())?,
                        "aes" => encrypt_aes(reader, &mut w, &ctx_pwd)?,
                        "kyber" => {
                            let (key, mut key_file) = NewKeyFile::create(key_out, &output)?;
                            encrypt_kyber(reader, &mut w, &ctx_pwd, &mut key_file)?;
                            key_file.sync_all()?;
                            sync_parent(std::path::Path::new(&key.path));
                            new_key = Some(key);
                        }
                        _ => return Err(kaotik::Error::Format("Invalid mode. Use kaotik, aes, or kyber.".into())),
                    }
                    if let Some(k) = &mut new_key {
                        k.disarm();
                    }
                    guard.commit(w)?;
                    if let Some(k) = &mut new_key {
                        k.keep = true;
                    }
                    Ok(())
                })();
                pwd.zeroize();
                ctx_pwd.zeroize();
                result?;
                if mutating {
                    advance_mutation(&state_dir, &output, mutation_seed.as_ref())?;
                }
                return Ok(());
            }

            let result = (|| -> kaotik::Result<()> {
                let mut tmp_out = Vec::new();
                let mut new_key = None;
                match mode.to_lowercase().as_str() {
                    "kaotik" if strong_kdf => kaotik::encrypt_kaotik_strong(&mut input_reader, &mut tmp_out, &ctx_pwd, frame_opts())?,
                    "kaotik" => kaotik::encrypt_kaotik_with(&mut input_reader, &mut tmp_out, &ctx_pwd, frame_opts())?,
                    "aes" => encrypt_aes(&mut input_reader, &mut tmp_out, &ctx_pwd)?,
                    "kyber" => {
                        let (key, mut key_file) = NewKeyFile::create(key_out, &output)?;
                        encrypt_kyber(&mut input_reader, &mut tmp_out, &ctx_pwd, &mut key_file)?;
                        key_file.sync_all()?;
                        sync_parent(std::path::Path::new(&key.path));
                        new_key = Some(key);
                    }
                    _ => {
                        return Err(kaotik::Error::Format(
                            "Invalid mode. Use kaotik, aes, or kyber.".into(),
                        ));
                    }
                }

                let final_blob = if let Some(expiry) = not_after_unix {
                    cli_ext::deadman_wrap(&tmp_out, expiry, emergency_key.as_deref())
                        .map_err(kaotik::Error::Format)?
                } else {
                    tmp_out
                };

                let mut wrapped = final_blob;
                if quantum_canary {
                    wrapped = cli_ext::quantum_canary_wrap(&wrapped, &ctx_pwd)
                        .map_err(kaotik::Error::Format)?;
                }
                if entropy_poison {
                    wrapped = cli_ext::entropy_poison_wrap(&wrapped, &ctx_pwd)
                        .map_err(kaotik::Error::Format)?;
                }
                if polymorphic {
                    wrapped = cli_ext::polymorphic_wrap(&wrapped, &ctx_pwd)
                        .map_err(kaotik::Error::Format)?;
                }

                if let Some(k) = &mut new_key {
                    k.disarm();
                }
                if output == "-" {
                    if mutating {
                        // Durum ilerlemez, ama sonraki şifrelemeler ilerletince de tohum bulunabilsin.
                        cli_ext::record_mutation(&state_dir, &wrapped[..], mutation_seed.as_ref())
                            .map_err(kaotik::Error::Format)?;
                    }
                    write_stdout(&wrapped)?;
                } else {
                    write_atomic(&output, &wrapped)?;
                }
                if let Some(k) = &mut new_key {
                    k.keep = true;
                }
                Ok(())
            })();

            pwd.zeroize();
            ctx_pwd.zeroize();
            result?;
            if mutating && output != "-" {
                advance_mutation(&state_dir, &output, mutation_seed.as_ref())?;
            }
            Ok(())
        }
        Commands::Decrypt {
            strong_kdf,
            input,
            output,
            password,
            mode,
            key_file,
            gps,
            time_slot,
            mutating,
            honey,
            emergency_key,
            entropy_poison,
            polymorphic,
            quantum_canary,
            from,
        } => {
            if strong_kdf && mode.to_lowercase() != "kaotik" {
                return Err(kaotik::Error::Format("--strong-kdf works with kaotik mode".into()));
            }
            let expected = match &from {
                Some(_) if mode.to_lowercase() != "kaotik" => {
                    return Err(kaotik::Error::Format("--from works with kaotik mode only".into()))
                }
                Some(p) => Some(kaotik::signfile::VerifyingKey::from_bytes(&std::fs::read(p)?)?),
                None => None,
            };
            if key_file.as_deref().is_some_and(|k| same_file(k, &output)) {
                return Err(kaotik::Error::Format("--key-file and --output must be different files".into()));
            }
            let env_pass = env_password();
            let mut pwd = Zeroizing::new(get_password(env_pass, password)?);
            // Konumlanabilir (normal) dosya akışla çözülür; boru, FIFO ve `-` önce belleğe okunur.
            let streamable = input != "-" && std::fs::metadata(&input).is_ok_and(|m| m.is_file());
            let mut input_blob = Vec::new();
            if input == "-" {
                io::stdin().read_to_end(&mut input_blob)?;
            } else if !streamable {
                File::open(&input)?.read_to_end(&mut input_blob)?;
            }
            let mutation_seed = if mutating {
                let seed = if !streamable {
                    cli_ext::mutation_seed_for(&state_dir, &input_blob[..])
                } else {
                    cli_ext::mutation_seed_for(&state_dir, File::open(&input)?)
                };
                seed.map_err(kaotik::Error::Format)?
            } else {
                None
            };
            let mut ctx_pwd = Zeroizing::new(cli_ext::derive_context_password(
                &pwd,
                gps.as_deref(),
                time_slot.as_deref(),
                mutation_seed.as_ref(),
            ));

            // Hızlı yol: ek katman / honey yoksa ve dosya doğrudan KAOS ise akışla çöz.
            if !(polymorphic || entropy_poison || quantum_canary || honey) && streamable && output != "-" {
                let mut f = File::open(&input)?;
                let mut magic = [0u8; 4];
                let got = f.read_exact(&mut magic).is_ok();
                // Etiketli KAOS ya da etiketsiz (v12 gizli) dosya: ikisi de akışla çözülür.
                let is_plain = got && (&magic == kaotik::format::MAGIC || !is_layer_magic(&magic));
                f.seek(io::SeekFrom::Start(0))?;
                let len = f.metadata()?.len();
                let f = Progress::new(f, len);
                if is_plain {
                    let result = (|| -> kaotik::Result<()> {
                        let reader = io::BufReader::with_capacity(1 << 20, f);
                        let (guard, out) = AtomicOutput::create(&output)?;
                        let mut w = io::BufWriter::with_capacity(1 << 20, out);
                        match mode.to_lowercase().as_str() {
                            "kaotik" => {
                                let info = if strong_kdf {
                                    kaotik::decrypt_kaotik_seekable_strong(reader, &mut w, &ctx_pwd)?
                                } else {
                                    kaotik::decrypt_kaotik_seekable(reader, &mut w, &ctx_pwd)?
                                };
                                check_frame_sender(info.as_ref(), expected.as_ref())?;
                                let meta = info.and_then(|i| i.meta);
                                return guard.commit_maybe_dir(w, meta.as_deref());
                            }
                            "aes" => decrypt_aes(reader, &mut w, &ctx_pwd)?,
                            "kyber" => {
                                let path = key_file.ok_or_else(|| kaotik::Error::Format("Kyber requires --key-file".into()))?;
                                decrypt_kyber(reader, &mut w, &ctx_pwd, &mut File::open(&path)?)?;
                            }
                            _ => return Err(kaotik::Error::Format("Invalid mode. Use kaotik, aes, or kyber.".into())),
                        }
                        guard.commit(w)?;
                        Ok(())
                    })();
                    pwd.zeroize();
                    ctx_pwd.zeroize();
                    return result;
                }
            }

            if streamable {
                File::open(&input)?.read_to_end(&mut input_blob)?;
            }

            let result = (|| -> kaotik::Result<Option<Vec<u8>>> {
                // Kopya yalnızca honey için gerekir (hata durumunda sahte içerik özgün veriden üretilir).
                let mut outer = if honey { input_blob.clone() } else { std::mem::take(&mut input_blob) };
                if polymorphic {
                    outer = cli_ext::polymorphic_unwrap(&outer, &ctx_pwd)
                        .map_err(kaotik::Error::Format)?;
                }
                if entropy_poison {
                    outer = cli_ext::entropy_poison_unwrap(&outer, &ctx_pwd)
                        .map_err(kaotik::Error::Format)?;
                }
                if quantum_canary {
                    outer = cli_ext::quantum_canary_unwrap(&outer, &ctx_pwd)
                        .map_err(kaotik::Error::Format)?;
                }

                let unwrapped = cli_ext::deadman_unwrap(&outer, emergency_key.as_deref())
                    .map_err(kaotik::Error::Format)?;
                // Düz metin şifreli metinden kısadır: baştan ayrılan tampon büyürken sıfırlanmamış
                // eski kopyalar bırakmaz.
                let mut out_buf = Zeroizing::new(Vec::with_capacity(unwrapped.len()));
                let mut reader = io::Cursor::new(unwrapped);

                match mode.to_lowercase().as_str() {
                    "kaotik" => {
                        let info = if strong_kdf {
                            kaotik::decrypt_kaotik_seekable_strong(&mut reader, &mut *out_buf, &ctx_pwd)?
                        } else {
                            kaotik::decrypt_kaotik_seekable(&mut reader, &mut *out_buf, &ctx_pwd)?
                        };
                        check_frame_sender(info.as_ref(), expected.as_ref())?;
                        if info.and_then(|i| i.meta).as_deref() == Some(kaotik::archive::DIR_META) {
                            if output == "-" {
                                return Err(kaotik::Error::Format("This file holds a folder; give -o <folder>".into()));
                            }
                            extract_dir_to(&out_buf[..], &output)?;
                            return Ok(None);
                        }
                    }
                    "aes" => decrypt_aes(&mut reader, &mut *out_buf, &ctx_pwd)?,
                    "kyber" => {
                        let path = key_file.ok_or_else(|| kaotik::Error::Format("Kyber requires --key-file".into()))?;
                        let mut key_read = File::open(&path)?;
                        decrypt_kyber(&mut reader, &mut *out_buf, &ctx_pwd, &mut key_read)?;
                    }
                    _ => {
                        return Err(kaotik::Error::Format(
                            "Invalid mode. Use kaotik, aes, or kyber.".into(),
                        ));
                    }
                }
                Ok(Some(std::mem::take(&mut *out_buf)))
            })();

            let final_output = Zeroizing::new(match result {
                Ok(Some(v)) => v,
                Ok(None) => {
                    pwd.zeroize();
                    ctx_pwd.zeroize();
                    return Ok(());
                }
                Err(_) if honey => cli_ext::generate_honey_decoy(&input_blob, &ctx_pwd, &mode),
                Err(e) => {
                    pwd.zeroize();
                    ctx_pwd.zeroize();
                    return Err(e);
                }
            });

            if output == "-" {
                write_stdout(&final_output)?;
            } else {
                write_atomic(&output, &final_output)?;
            }

            pwd.zeroize();
            ctx_pwd.zeroize();
            Ok(())
        }
        Commands::Verify { input } => {
            let reader: Box<dyn Read> = if input == "-" {
                Box::new(io::stdin())
            } else {
                Box::new(File::open(&input)?)
            };
            verify_file(reader)?;
            println!("OK: file structure valid.");
            Ok(())
        }
        Commands::ChaffPack {
            input,
            output,
            password,
            fake_packets,
        } => {
            let password = Zeroizing::new(get_password(env_password(), password)?);
            let payload = std::fs::read(&input)?;
            let packed = cli_ext::chaff_pack(&payload, &password, fake_packets)
                .map_err(kaotik::Error::Format)?;
            write_atomic(&output, &packed)?;
            Ok(())
        }
        Commands::ChaffUnpack {
            input,
            output,
            password,
        } => {
            let password = Zeroizing::new(get_password(env_password(), password)?);
            let blob = std::fs::read(&input)?;
            let payload = Zeroizing::new(cli_ext::chaff_unpack(&blob, &password).map_err(kaotik::Error::Format)?);
            write_atomic(&output, &payload)?;
            Ok(())
        }
        Commands::StegoEmbed {
            carrier,
            input,
            output,
            password,
        } => {
            let password = Zeroizing::new(get_password(env_password(), password)?);
            let carrier_bytes = std::fs::read(&carrier)?;
            let secret = std::fs::read(&input)?;
            let stego = cli_ext::stego_embed(&carrier_bytes, &secret, &password)
                .map_err(kaotik::Error::Format)?;
            write_atomic(&output, &stego)?;
            Ok(())
        }
        Commands::StegoExtract {
            input,
            output,
            password,
        } => {
            let password = Zeroizing::new(get_password(env_password(), password)?);
            let stego = std::fs::read(&input)?;
            let payload = Zeroizing::new(cli_ext::stego_extract(&stego, &password).map_err(kaotik::Error::Format)?);
            write_atomic(&output, &payload)?;
            Ok(())
        }
        Commands::SealSwitch {
            input,
            output,
            not_after_unix,
            emergency_key,
        } => {
            let blob = std::fs::read(&input)?;
            let wrapped = cli_ext::deadman_wrap(&blob, not_after_unix, emergency_key.as_deref())
                .map_err(kaotik::Error::Format)?;
            write_atomic(&output, &wrapped)?;
            Ok(())
        }
        Commands::UnsealSwitch {
            input,
            output,
            emergency_key,
        } => {
            let blob = std::fs::read(&input)?;
            let unwrapped =
                cli_ext::deadman_unwrap(&blob, emergency_key.as_deref()).map_err(kaotik::Error::Format)?;
            write_atomic(&output, &unwrapped)?;
            Ok(())
        }
        Commands::PlausibleCreate {
            decoy_input,
            hidden_input,
            output,
            decoy_password,
            hidden_password,
            reserve,
        } => {
            // `decrypt` ile aynı parola dönüşümü (bağlam türetme) uygulanır. Güç denetimi ham parola
            // üzerinde: bağlam soneki her parolayı kuralı geçecek kadar uzatır.
            let ctx = |p: &str| -> kaotik::Result<Zeroizing<String>> {
                kaotik::validate_password(p)?;
                Ok(Zeroizing::new(cli_ext::derive_context_password(p, None, None, None)))
            };
            let half = |var: &str, flag: &str, arg| {
                password_from(env_secret(var)?, arg, var, flag, &format!("Missing {var} or {flag}"))
            };
            let decoy_password = ctx(&half("KAOTIK_DECOY_PASSWORD", "--decoy-password", decoy_password)?)?;
            let reserve = reserve.as_deref().map(parse_size).transpose()?.unwrap_or(0);
            let decoy = File::open(&decoy_input)?;
            let decoy_len = decoy.metadata()?.len();
            let hidden_password = match &hidden_input {
                Some(_) => Some(ctx(&half("KAOTIK_HIDDEN_PASSWORD", "--hidden-password", hidden_password)?)?),
                None => None,
            };
            let hidden = match &hidden_input {
                Some(p) => {
                    let f = File::open(p)?;
                    let n = f.metadata()?.len();
                    Some((io::BufReader::new(f), n, hidden_password.as_deref().map(|s| s.as_str()).unwrap_or_default()))
                }
                None => None,
            };
            let (guard, out) = AtomicOutput::create(&output)?;
            let mut w = io::BufWriter::with_capacity(1 << 20, out);
            kaotik::encrypt_deniable(io::BufReader::new(decoy), decoy_len, &decoy_password, hidden, reserve, &mut w)?;
            guard.commit(w)?;
            Ok(())
        }
        Commands::PlausibleOpen {
            input,
            output,
            password,
        } => {
            let raw = Zeroizing::new(get_password(env_password(), password)?);
            let blob = std::fs::read(&input)?;
            let stealth = || -> kaotik::Result<Zeroizing<Vec<u8>>> {
                let password = Zeroizing::new(cli_ext::derive_context_password(&raw, None, None, None));
                let mut out = Zeroizing::new(Vec::new());
                kaotik::decrypt_kaotik_seekable(io::Cursor::new(&blob), &mut *out, &password)?;
                Ok(out)
            };
            // Eski (etiketli) kapsayıcılar okunmaya devam eder. Etiketsiz dosya rastgele baytlardır
            // ve 2⁻³² olasılıkla "PDN1" ile başlayabilir: o yol tutmazsa etiketsiz yol denenir.
            let opened = if blob.starts_with(b"PDN1") {
                match cli_ext::plausible_open(&blob, &raw) {
                    Ok(v) => Zeroizing::new(v),
                    Err(e) => stealth().map_err(|_| kaotik::Error::Format(e))?,
                }
            } else {
                stealth()?
            };
            write_atomic(&output, &opened)?;
            Ok(())
        }
        Commands::Migrate { input, output, password, strong_kdf, new_password, key_file, to, sign_with, new_signer } => {
            let old_pwd = Zeroizing::new(get_password(env_password(), password)?);
            let new_pwd = Zeroizing::new(
                new_password
                    .or(env_secret("KAOTIK_NEW_PASSWORD")?)
                    .unwrap_or_else(|| old_pwd.to_string()),
            );
            kaotik::validate_password(&new_pwd)?;
            let to = to.to_lowercase();
            if to != "aes" && to != "kaotik" {
                return Err(kaotik::Error::Format("--to must be aes or kaotik".into()));
            }
            if sign_with.is_some() && to != "kaotik" {
                return Err(kaotik::Error::Format("--sign-with needs --to kaotik".into()));
            }
            let signer = sign_with.as_deref().map(load_signing_key).transpose()?;
            let blob = std::fs::read(&input)?;
            // Etiketsiz dosya: v12 gizli kaotik (ya da inkâr edilebilir dosyanın bir yarısı).
            let stealth = !blob.starts_with(kaotik::format::MAGIC);
            let (version, fmt) = if stealth {
                (kaotik::format::VERSION_KAOTIK_STEALTH, kaotik::FORMAT_KAOTIK)
            } else {
                kaotik::read_header(&mut io::Cursor::new(&blob))?
            };
            if strong_kdf && fmt != kaotik::FORMAT_KAOTIK {
                return Err(kaotik::Error::Format("--strong-kdf works with kaotik files only".into()));
            }
            // Güçlü profil sessizce düşürülmez.
            if strong_kdf && to != "kaotik" {
                return Err(kaotik::Error::Format(
                    "--strong-kdf keeps the strong profile, which only kaotik files have: add --to kaotik".into(),
                ));
            }
            // CLI ile oluşturulan dosyalar bağlam türetilmiş parolayı, kütüphane/FFI ile
            // oluşturulanlar ham parolayı kullanır: önce CLI biçimi, sonra ham parola denenir.
            let old_ctx = Zeroizing::new(cli_ext::derive_context_password(&old_pwd, None, None, None));
            let try_decrypt = |pw: &str| -> kaotik::Result<(Zeroizing<Vec<u8>>, String, Option<kaotik::frame::FrameInfo>)> {
                let mut plain = Zeroizing::new(Vec::new());
                let mut info = None;
                let from = match fmt {
                    kaotik::FORMAT_KAOTIK => {
                        let r = io::Cursor::new(&blob);
                        info = if strong_kdf {
                            kaotik::decrypt_kaotik_seekable_strong(r, &mut *plain, pw)?
                        } else {
                            kaotik::decrypt_kaotik_seekable(r, &mut *plain, pw)?
                        };
                        format!("kaotik v{version}")
                    }
                    kaotik::FORMAT_AES => {
                        decrypt_aes(io::Cursor::new(&blob), &mut *plain, pw)?;
                        format!("aes v{version}")
                    }
                    kaotik::FORMAT_KYBER => {
                        let path = key_file
                            .as_deref()
                            .ok_or_else(|| kaotik::Error::Format("Kyber files need --key-file".into()))?;
                        decrypt_kyber(io::Cursor::new(&blob), &mut *plain, pw, &mut File::open(path)?)?;
                        format!("kyber-768 v{version}")
                    }
                    _ => return Err(kaotik::Error::Format("Unknown format".into())),
                };
                Ok((plain, from, info))
            };
            let ((plain, from, info), used_pwd) = match try_decrypt(&old_ctx) {
                Ok(r) => (r, &old_ctx[..]),
                Err(kaotik::Error::Crypto(_)) => (try_decrypt(&old_pwd)?, &old_pwd[..]),
                Err(e) => return Err(e),
            };
            // İnkâr edilebilir (iki eşit yarılı) dosya: açılan içerik bir yarıdır; yeniden yazmak diğer
            // yarıyı (gizli içerik olabilir) sessizce silerdi.
            if stealth && blob.len() % 2 == 0 {
                let half = blob.len() / 2;
                let opens = |part: &[u8]| {
                    let r = io::Cursor::new(part);
                    if strong_kdf {
                        kaotik::decrypt_kaotik_seekable_strong(r, io::sink(), used_pwd).is_ok()
                    } else {
                        kaotik::decrypt_kaotik_seekable(r, io::sink(), used_pwd).is_ok()
                    }
                };
                if opens(&blob[..half]) || opens(&blob[half..]) {
                    return Err(kaotik::Error::Format(
                        "This is a deniable (two-part) file; migrating would drop the other part. Rebuild it with plausible-create".into(),
                    ));
                }
            }
            // İmza yalnızca imzacının gizli anahtarıyla yeniden atılabilir; klasör bilgisi yalnızca
            // kaotik çerçevede taşınır. İkisi de sessizce düşürülmez.
            // Kimlik de sessizce değişmez: başka anahtarla imzalamak için --new-signer gerekir.
            if let Some(s) = info.as_ref().and_then(|i| i.signer.as_ref()) {
                match &signer {
                    None => {
                        return Err(kaotik::Error::Format(format!(
                            "File is signed by {}; migrating would drop the signature. Re-sign with --to kaotik --sign-with <key>",
                            s.fingerprint()
                        )))
                    }
                    Some(k) if k.verifying_key().to_bytes() != s.to_bytes() && !new_signer => {
                        return Err(kaotik::Error::Format(format!(
                            "File is signed by {}, but --sign-with is {}; add --new-signer to change the signer",
                            s.fingerprint(),
                            k.verifying_key().fingerprint()
                        )))
                    }
                    Some(k) if k.verifying_key().to_bytes() != s.to_bytes() => {
                        eprintln!("Signer changed: {} -> {}", s.fingerprint(), k.verifying_key().fingerprint());
                    }
                    Some(_) => {}
                }
            }
            // İmzalı bağlam (kütüphaneyle yazılmış dosyada alıcı listesi gibi) aynı imzacıda korunur;
            // yeni imzacı, seçmediği bir bağlamı onaylamış olmasın diye düşürülür.
            let signer_changed = info.as_ref().and_then(|i| i.signer.as_ref()).zip(signer.as_ref()).is_some_and(|(s, k)| k.verifying_key().to_bytes() != s.to_bytes());
            let (meta, ctx) = info.map_or((None, Vec::new()), |i| (i.meta, if signer_changed { Vec::new() } else { i.ctx }));
            if meta.is_some() && to != "kaotik" {
                return Err(kaotik::Error::Format("This file holds a folder; use --to kaotik".into()));
            }
            let new_ctx = Zeroizing::new(cli_ext::derive_context_password(&new_pwd, None, None, None));
            let mut out = Vec::new();
            if to == "aes" {
                encrypt_aes(io::Cursor::new(&plain[..]), &mut out, &new_ctx)?;
            } else {
                let opts = kaotik::frame::FrameOptions { signer: signer.as_ref(), pad: true, meta, ctx, ..Default::default() };
                if strong_kdf {
                    kaotik::encrypt_kaotik_strong(io::Cursor::new(&plain[..]), &mut out, &new_ctx, opts)?;
                } else {
                    kaotik::encrypt_kaotik_with(io::Cursor::new(&plain[..]), &mut out, &new_ctx, opts)?;
                }
            }
            let new_ver = match kaotik::read_header(&mut io::Cursor::new(&out)) {
                Ok((v, _)) => v,
                Err(_) => kaotik::format::VERSION_KAOTIK_STEALTH,
            };
            write_atomic(&output, &out)?;
            eprintln!("Migrated: {from} -> {to} v{new_ver} (Argon2id).");
            Ok(())
        }
        Commands::Keygen { output, protect, strong_kdf, keyring, split, yubikey, expires, tpm, tpm_pcr } => {
            let km = kaotik::keyfile::KeyMaterial::generate(match &expires {
                Some(e) => parse_expiry(e)?,
                None => 0,
            })?;
            if tpm {
                if keyring.is_some() || split.is_some() || yubikey.is_some() {
                    return Err(kaotik::Error::Format("--tpm cannot be combined with --keyring, --split or --yubikey".into()));
                }
                let pcrs = tpm_pcr.as_deref().map(tpm::parse_pcrs).transpose()?;
                let pin = if protect {
                    let pw = Zeroizing::new(get_key_password()?);
                    kaotik::validate_password(&pw)?;
                    Some(pw)
                } else {
                    None
                };
                let (key_path, pub_path) = (format!("{output}.key"), format!("{output}.pub"));
                for p in [&key_path, &pub_path] {
                    if std::path::Path::new(p).exists() {
                        return Err(kaotik::Error::Format(format!("{p} already exists; refusing to overwrite a key")));
                    }
                }
                let blob = if pin.is_none() && pcrs.is_none() {
                    tpm::seal(&km.to_bytes())?
                } else {
                    tpm::seal_v2(&km.to_bytes(), pin.as_deref().map(|s| s.as_str()), pcrs, lock_params(strong_kdf))?
                };
                write_new_private(&key_path, &blob)?;
                eprintln!("Secret key: {key_path} (sealed to this machine's TPM; useless elsewhere)");
                return write_public_card(&km, &pub_path);
            }
            if let Some(slot) = yubikey {
                if protect || keyring.is_some() || split.is_some() {
                    return Err(kaotik::Error::Format("--yubikey cannot be combined with --protect, --keyring or --split".into()));
                }
                let (key_path, pub_path) = (format!("{output}.key"), format!("{output}.pub"));
                for p in [&key_path, &pub_path] {
                    if std::path::Path::new(p).exists() {
                        return Err(kaotik::Error::Format(format!("{p} already exists; refusing to overwrite a key")));
                    }
                }
                let blob = yubikey::lock(slot, &km.to_bytes())?;
                write_new_private(&key_path, &blob)?;
                eprintln!("Secret key: {key_path} (bound to YubiKey slot {slot})");
                return write_public_card(&km, &pub_path);
            }
            if let Some(spec) = split {
                if protect || keyring.is_some() {
                    return Err(kaotik::Error::Format("--split cannot be combined with --protect or --keyring".into()));
                }
                let pub_path = format!("{output}.pub");
                if std::path::Path::new(&pub_path).exists() {
                    return Err(kaotik::Error::Format(format!("{pub_path} already exists; refusing to overwrite a key")));
                }
                write_shares(&km, &spec, &output)?;
                return write_public_card(&km, &pub_path);
            }
            let secret = km.to_bytes();
            let secret_out: Zeroizing<Vec<u8>> = if protect {
                let pw = Zeroizing::new(get_key_password()?);
                kaotik::validate_password(&pw)?;
                Zeroizing::new(kaotik::keystore::lock(&pw, &secret, lock_params(strong_kdf))?)
            } else {
                secret
            };
            let pub_path = format!("{output}.pub");
            for p in [format!("{output}.key"), pub_path.clone()] {
                if std::path::Path::new(&p).exists() {
                    return Err(kaotik::Error::Format(format!("{p} already exists; refusing to overwrite a key")));
                }
            }
            if let Some(name) = &keyring {
                keyring_store(name, &km.to_bytes())?;
                eprintln!("Secret key stored in OS keyring as \"{name}\".");
                if protect {
                    let key_path = format!("{output}.key");
                    write_new_private(&key_path, &secret_out)?;
                    eprintln!("Password-protected backup: {key_path}");
                }
            } else {
                let key_path = format!("{output}.key");
                write_new_private(&key_path, &secret_out)?;
                eprintln!("Secret key: {key_path} (keep it private{})", if protect { ", password-protected" } else { "" });
            }
            write_public_card(&km, &pub_path)
        }
        Commands::Split { key, split, output } => {
            let raw = kaotik::memlock::Locked::read_file(&key)?;
            let km = load_key_material(&raw)?;
            write_shares(&km, &split, &output)?;
            eprintln!("Now store the shares in different places and delete {key} if you no longer want a single copy.");
            Ok(())
        }
        Commands::Combine { shares, output } => {
            let km = load_shares(&shares)?;
            write_new_private(&output, &km.to_bytes())?;
            eprintln!("Secret key: {output}");
            print_fingerprint(&kaotik::keyfile::PublicCard::parse(&km.public_card())?.fingerprint(), false)
        }
        Commands::Card { key, keyring, shares, output } => {
            let km = select_key_material(key, keyring, &shares)?;
            write_public_card(&km, &output)?;
            if !kaotik::keyfile::PublicCard::parse(&km.public_card())?.pk.has_hqc() {
                eprintln!("Note: this is an old (v1) key without a seed, so its card has no HQC part; make a new key for three families");
            }
            Ok(())
        }
        Commands::Revoke { key, keyring, shares, output } => {
            let km = select_key_material(key, keyring, &shares)?;
            let cert = km.revocation()?;
            write_new_private(&output, &cert)?;
            let fp = kaotik::keyfile::PublicCard::parse(&km.public_card())?.fingerprint();
            eprintln!(
                "Revocation certificate for {fp}: {output}\nPublish it next to the public key (as <name>.revoke) to stop \
                 people encrypting to this key. Keep it private until then: anyone holding it can revoke the key."
            );
            Ok(())
        }
        Commands::PaperBackup { key, keyring, shares, split } => {
            let km = select_key_material(key, keyring, &shares)?;
            let payload = km.paper_payload()?;
            let fp = kaotik::keyfile::PublicCard::parse(&km.public_card())?.fingerprint();
            eprintln!("Write these words on paper. Anyone who sees them has your key. Key {fp}");
            let lines: Vec<String> = match split {
                None => vec![kaotik::paper::encode(&payload[..])?.join(" ")],
                Some(spec) => {
                    let (k, n) = parse_split(&spec)?;
                    eprintln!("{n} shares; any {k} recover the key, fewer reveal nothing. Keep them in different places.");
                    kaotik::paper::split(&payload, k, n)?
                }
            };
            for (i, line) in lines.iter().enumerate() {
                if lines.len() > 1 {
                    println!("Share {}:", i + 1);
                }
                for (j, chunk) in line.split(' ').collect::<Vec<_>>().chunks(6).enumerate() {
                    let cells: Vec<String> = chunk.iter().enumerate().map(|(c, w)| format!("{:>2}. {w:<9}", j * 6 + c + 1)).collect();
                    println!("  {}", cells.join(" "));
                }
            }
            Ok(())
        }
        Commands::PaperRestore { output, protect, strong_kdf } => {
            eprintln!("Type the words (one share per line for split backups), then an empty line or EOF:");
            // "Share N:" başlıkları payları ayırır; başlık yoksa her satır bir pay ya da hepsi tek anahtar.
            let mut groups: Vec<String> = Vec::new();
            let mut raw: Vec<String> = Vec::new();
            let mut headers = false;
            for line in io::stdin().lines() {
                let line = Zeroizing::new(line?);
                let t = line.trim();
                if t.is_empty() {
                    if raw.is_empty() {
                        continue;
                    }
                    break;
                }
                if t.starts_with("Share") {
                    headers = true;
                    groups.push(String::new());
                    continue;
                }
                raw.push(t.to_string());
                match groups.last_mut() {
                    Some(g) => {
                        g.push(' ');
                        g.push_str(t);
                    }
                    None => groups.push(t.to_string()),
                }
            }
            let payload = if headers { kaotik::paper::restore(&groups) } else { Err(kaotik::Error::Format(String::new())) }
                .or_else(|_| kaotik::paper::restore(&raw))
                .or_else(|_| kaotik::paper::restore(&[raw.join(" ")]))?;
            groups.zeroize();
            raw.zeroize();
            let km = kaotik::keyfile::KeyMaterial::from_paper(&payload);
            let (key_path, pub_path) = (format!("{output}.key"), format!("{output}.pub"));
            for p in [&key_path, &pub_path] {
                if std::path::Path::new(p).exists() {
                    return Err(kaotik::Error::Format(format!("{p} already exists; refusing to overwrite a key")));
                }
            }
            let secret = km.to_bytes();
            let out: Zeroizing<Vec<u8>> = if protect {
                let pw = Zeroizing::new(get_key_password()?);
                kaotik::validate_password(&pw)?;
                Zeroizing::new(kaotik::keystore::lock(&pw, &secret, lock_params(strong_kdf))?)
            } else {
                secret
            };
            write_new_private(&key_path, &out)?;
            eprintln!("Secret key: {key_path}");
            write_public_card(&km, &pub_path)
        }
        Commands::Seal { input, output, to, sign_with, no_pad, revoked, trust, threshold, labeled, repair: _, size_class } => {
            let size_class = parse_size_class(size_class.as_deref())?;
            let pks = load_public_keys(&to, &revoked, &load_trusted(&trust)?)?;
            let signer = match sign_with {
                Some(p) => Some(load_signing_key(&p)?),
                None => None,
            };
            let (reader, meta) = open_input(&input)?;
            let (guard, f) = AtomicOutput::create(&output)?;
            let mut w = io::BufWriter::new(f);
            let opts = kaotik::keyfile::SealOptions { signer: signer.as_ref(), pad: !no_pad, meta, threshold, labeled, size_class };
            kaotik::keyfile::seal_with(&pks, opts, reader, &mut w)?;
            guard.commit(w)?;
            if let Some(k) = threshold {
                eprintln!("Threshold file: any {k} of the {} recipients must cooperate to open it", pks.len());
            }
            if let Some(sk) = &signer {
                eprintln!("Signed by {}", sk.verifying_key().fingerprint());
            }
            Ok(())
        }
        Commands::ShareOpen { input, output, key, keyring, shares, to } => {
            let sk = select_secret_key(key, keyring, &shares)?;
            let part = kaotik::keyfile::open_part(&sk, io::BufReader::new(File::open(&input)?))?;
            let (guard, f) = AtomicOutput::create(&output)?;
            let mut w = io::BufWriter::new(f);
            match to {
                Some(p) => {
                    let pks = load_public_keys(std::slice::from_ref(&p), &[], &[])?;
                    kaotik::keyfile::seal_with(&pks, Default::default(), &part[..], &mut w)?;
                    guard.commit(w)?;
                    eprintln!("Your part is in {output}, encrypted to {p}. Send it to that person.");
                }
                None => {
                    w.write_all(&part)?;
                    guard.commit(w)?;
                    eprintln!(
                        "WARNING: {output} is your UNENCRYPTED part. With enough parts anyone can open the file;\n\
                         send it only over a secure channel (better: use --to <combiner>.pub)."
                    );
                }
            }
            Ok(())
        }
        Commands::Open { input, output, from, key, keyring, shares, also_keys, parts } => {
            let sk = select_secret_key(key, keyring, &shares)?;
            let mut extra = Vec::new();
            for p in &also_keys {
                extra.push(load_key_material(&kaotik::memlock::Locked::read_file(p)?)?.into_kem());
            }
            // Pay dosyaları düz (KPRT) ya da birleştiricinin anahtarına şifreli olabilir.
            let mut part_bytes: Vec<Zeroizing<Vec<u8>>> = Vec::new();
            for p in &parts {
                let raw = std::fs::read(p)?;
                if raw.len() == kaotik::keyfile::PART_LEN && raw.starts_with(b"KPRT") {
                    part_bytes.push(Zeroizing::new(raw));
                } else {
                    let mut out = Zeroizing::new(Vec::new());
                    kaotik::keyfile::open_full(&sk, &raw[..], &mut *out)
                        .map_err(|_| kaotik::Error::Format(format!("{p}: not a part, or not encrypted to your key")))?;
                    part_bytes.push(out);
                }
            }
            let mut keys: Vec<&kaotik::hybrid::HybridKemSecretKey> = vec![&sk];
            keys.extend(extra.iter());
            let part_refs: Vec<&[u8]> = part_bytes.iter().map(|p| &p[..]).collect();
            let expected = match from {
                Some(p) => Some(kaotik::signfile::VerifyingKey::from_bytes(&std::fs::read(p)?)?),
                None => None,
            };
            let reader = io::BufReader::with_capacity(1 << 20, open_with_progress(&input)?);
            let (guard, f) = AtomicOutput::create(&output)?;
            let mut w = io::BufWriter::new(f);
            let info = kaotik::keyfile::open_with(&keys, &part_refs, reader, &mut w)?;
            check_sender(&info, expected.as_ref())?;
            guard.commit_maybe_dir(w, info.meta.as_deref())?;
            Ok(())
        }
        Commands::Rekey { input, output, key, keyring, shares, to, revoked, trust } => {
            let sk = select_secret_key(key, keyring, &shares)?;
            let pks = load_public_keys(&to, &revoked, &load_trusted(&trust)?)?;
            let reader = io::BufReader::new(File::open(&input)?);
            let (guard, f) = AtomicOutput::create(&output)?;
            let mut w = io::BufWriter::new(f);
            kaotik::keyfile::rekey(&sk, &pks, reader, &mut w)?;
            guard.commit(w)?;
            eprintln!("Rekeyed for {} recipient(s)", pks.len());
            Ok(())
        }
        Commands::SignKeygen { output, protect, strong_kdf } => {
            let (key_path, pub_path) = (format!("{output}.sigkey"), format!("{output}.sigpub"));
            for p in [&key_path, &pub_path] {
                if std::path::Path::new(p).exists() {
                    return Err(kaotik::Error::Format(format!("{p} already exists; refusing to overwrite a key")));
                }
            }
            let sk = kaotik::signfile::SigningKey::generate()?;
            let secret = sk.to_bytes();
            let secret_out = if protect {
                let pw = Zeroizing::new(get_key_password()?);
                kaotik::validate_password(&pw)?;
                Zeroizing::new(kaotik::keystore::lock(&pw, &secret, lock_params(strong_kdf))?)
            } else {
                secret
            };
            write_new_private(&key_path, &secret_out)?;
            let vk = sk.verifying_key();
            write_new_public(&pub_path, &vk.to_bytes())?;
            eprintln!("Signing key: {key_path} (keep it private)\nPublic key: {pub_path} (publish this)");
            print_fingerprint(&vk.fingerprint(), false)
        }
        Commands::Sign { input, key, output } => {
            let raw = kaotik::memlock::Locked::read_file(&key)?;
            let pw = env_password().filter(|s| !s.is_empty()).map(Zeroizing::new);
            let sk = kaotik::signfile::SigningKey::from_bytes(&raw, pw.as_deref().map(|s| s.as_str()))?;
            let sig = sk.sign(io::BufReader::new(File::open(&input)?))?;
            let out = output.unwrap_or_else(|| format!("{input}.sig"));
            let (guard, f) = AtomicOutput::create(&out)?;
            let mut w = io::BufWriter::new(f);
            w.write_all(&sig)?;
            guard.commit(w)?;
            eprintln!("Signature: {out}");
            Ok(())
        }
        Commands::VerifySig { input, sig, public } => {
            let vk = kaotik::signfile::VerifyingKey::from_bytes(&std::fs::read(&public)?)?;
            let sig = std::fs::read(sig.unwrap_or_else(|| format!("{input}.sig")))?;
            vk.verify(io::BufReader::new(File::open(&input)?), &sig)?;
            println!("OK: valid signature (Ed25519 + ML-DSA-87 + SLH-DSA), signer {}", vk.fingerprint());
            Ok(())
        }
        Commands::Info { input } => print_info(&input),
        Commands::RepairCreate { input, percent, output } => make_repair(&input, percent, output),
        Commands::Completions { shell } => {
            // Önce belleğe: clap_complete yazma hatasında (ör. kapanan boru) panikler.
            let mut buf = Vec::new();
            clap_complete::generate(shell, &mut Cli::command(), "kaotik", &mut buf);
            match io::stdout().write_all(&buf) {
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
                r => Ok(r?),
            }
        }
        Commands::Man { dir } => {
            std::fs::create_dir_all(&dir)?;
            clap_mangen::generate_to(Cli::command(), &dir)?;
            eprintln!("Man pages written to {dir} (view: man {dir}/kaotik.1)");
            Ok(())
        }
        Commands::Certify { card, with, label, output } => {
            let raw = std::fs::read(&card)?;
            let sk = load_signing_key(&with)?;
            let cert = kaotik::cert::certify(&sk, &raw, &label, kaotik::keyfile::today_days())?;
            let out = output.unwrap_or_else(|| cert_path(&card));
            write_new_public(&out, &cert)?;
            eprintln!(
                "Certificate: {out} (publish it next to {card})\nCard {} certified by {}",
                kaotik::keyfile::PublicCard::parse(&raw)?.fingerprint(),
                sk.verifying_key().fingerprint()
            );
            Ok(())
        }
        Commands::Fingerprint { file, qr } => {
            let raw = std::fs::read(&file)?;
            let fp = match raw.get(..4) {
                Some(b"KSGP") => kaotik::signfile::VerifyingKey::from_bytes(&raw)?.fingerprint(),
                _ => kaotik::keyfile::PublicCard::parse(&raw)?.fingerprint(),
            };
            print_fingerprint(&fp, qr)?;
            print_cert_status(&file, &raw);
            Ok(())
        }
        Commands::TimelockLock { input, output, duration } => {
            let secs = parse_duration(&duration)?;
            eprintln!("Measuring this computer's speed...");
            let rate = kaotik::timelock::squarings_per_second(1500)?;
            let t = rate.checked_mul(secs).ok_or_else(|| kaotik::Error::Format("Duration too long".into()))?;
            let (reader, meta) = open_input(&input)?;
            if meta.is_some() {
                return Err(kaotik::Error::Format("Time-lock a single file (archive a folder first with seal/encrypt)".into()));
            }
            let (guard, f) = AtomicOutput::create(&output)?;
            let mut w = io::BufWriter::new(f);
            kaotik::timelock::lock(t, reader, &mut w)?;
            guard.commit(w)?;
            eprintln!(
                "Locked: {t} sequential steps (~{} with kaotik on this computer at {rate}/s).\n\
                 Optimized big-number software (GMP) is ~2-3x faster on the same CPU, faster CPUs a few times more, \
                 custom hardware (ASIC) far more; more cores do not help.",
                human_duration(secs)
            );
            Ok(())
        }
        Commands::TimelockOpen { input, output, checkpoint } => {
            let mut r = io::BufReader::new(File::open(&input)?);
            let (t, n) = kaotik::timelock::read_header(&mut r)?;
            let cp_path = checkpoint.unwrap_or_else(|| format!("{input}.progress"));
            let mut solver = kaotik::timelock::Solver::new(&n, t);
            if let Ok(cp) = std::fs::read(&cp_path) {
                if solver.resume(&cp) {
                    eprintln!("Resuming from {cp_path}: {}/{t}", solver.done());
                } else {
                    eprintln!("{cp_path} does not match this file or is damaged; starting from the beginning");
                }
            }
            let start = std::time::Instant::now();
            let start_done = solver.done();
            let mut last_save = std::time::Instant::now();
            let mut save_warned = false;
            loop {
                let finished = solver.step(200_000);
                let el = start.elapsed().as_secs_f64().max(1e-9);
                let rate = (solver.done() - start_done) as f64 / el;
                let left = if rate > 0.0 { (t - solver.done()) as f64 / rate } else { 0.0 };
                eprint!(
                    "\r{:5.1}%  {}/{t}  ~{} left   ",
                    100.0 * solver.done() as f64 / t as f64,
                    solver.done(),
                    human_duration(left as u64)
                );
                if finished {
                    break;
                }
                if last_save.elapsed().as_secs() >= 30 {
                    // Kaydedilemeyen ilerleme hesabı durdurmaz: yalnızca kesilirse baştan başlanır.
                    if let Err(e) = write_atomic(&cp_path, &solver.checkpoint()) {
                        if !save_warned {
                            eprintln!("\nCannot save progress to {cp_path} ({e}); continuing without it");
                            save_warned = true;
                        }
                    }
                    last_save = std::time::Instant::now();
                }
            }
            eprintln!();
            let (guard, f) = AtomicOutput::create(&output)?;
            let mut w = io::BufWriter::new(f);
            kaotik::timelock::open_body(&solver, r, &mut w)?;
            guard.commit(w)?;
            let _ = std::fs::remove_file(&cp_path);
            eprintln!("Opened: {output}");
            Ok(())
        }
        Commands::RepairCheck { input, with } => {
            let sc = with.unwrap_or_else(|| format!("{input}.krep"));
            let rep = kaotik::repair::check(io::BufReader::new(File::open(&input)?), File::open(&sc)?)?;
            if rep.intact {
                println!("OK: {input} is intact ({} shards checked)", rep.shards);
                return Ok(());
            }
            println!(
                "{input}: DAMAGED — {} of {} shards bad{}, {} repair shard(s) bad",
                rep.bad_data,
                rep.shards,
                if rep.size_mismatch { ", size differs" } else { "" },
                rep.bad_parity
            );
            if rep.unrepairable_groups == 0 {
                println!("Repairable: run `kaotik repair-fix -i {input}`");
                Err(kaotik::Error::Format(format!("{input} is damaged")))
            } else {
                Err(kaotik::Error::Format(format!("Not repairable: {} group(s) lost too much", rep.unrepairable_groups)))
            }
        }
        Commands::RepairFix { input, with, output } => {
            let sc = with.unwrap_or_else(|| format!("{input}.krep"));
            let target = output.unwrap_or_else(|| input.clone());
            // Bütün parçalar onarım verisinden farklıysa `.krep` büyük olasılıkla dosyanın eski bir
            // sürümüne aittir: yerinde onarım yeni içeriği silerdi. Tek parçalık dosyada tek bir bozuk
            // bayt da bütün parçayı bozar; orada ayırt edilemez (özgün yine `.damaged` olarak kalır).
            if same_file(&target, &input) {
                let rep = kaotik::repair::check(io::BufReader::new(File::open(&input)?), File::open(&sc)?)?;
                if !rep.intact && rep.shards > 1 && rep.bad_data == rep.shards {
                    return Err(kaotik::Error::Format(format!(
                        "Every shard of {input} differs from {sc}: it may be repair data for an older version \
                         of the file. Repair into another file with -o and compare"
                    )));
                }
            }
            let (guard, o) = AtomicOutput::create(&target)?;
            let mut w = io::BufWriter::new(o);
            let n = kaotik::repair::repair(File::open(&input)?, File::open(&sc)?, &mut w)?;
            let in_place = same_file(&target, &input);
            if n == 0 && in_place {
                eprintln!("{input} was intact; nothing to repair");
                return Ok(());
            }
            // `.krep` doğrulanamaz (sahibi değiştirmiş olabilir): yerinde onarımda özgün dosya
            // `.damaged` olarak saklanır, onarım yanlışsa geri alınabilir.
            if in_place {
                let keep = format!("{input}.damaged");
                let mut src = File::open(&input)?;
                let mut dst = create_new_private(&keep).map_err(|e| match e.kind() {
                    io::ErrorKind::AlreadyExists => kaotik::Error::Format(format!(
                        "{keep} already exists (an earlier repair's original); move it away first"
                    )),
                    _ => e.into(),
                })?;
                io::copy(&mut src, &mut dst)?;
                dst.sync_all()?;
                sync_parent(std::path::Path::new(&keep));
                eprintln!("Original kept as {keep}");
            }
            // Yerinde onarım dosyanın izinlerini değiştirmez.
            if let Ok(m) = std::fs::metadata(&target) {
                w.get_ref().set_permissions(m.permissions())?;
            }
            guard.commit(w)?;
            if n == 0 {
                eprintln!("{input} was intact; copied to {target}");
            } else {
                eprintln!("Repaired {n} shard(s); result verified against the recorded checksum: {target}");
            }
            Ok(())
        }
        Commands::Selftest => {
            let t = std::time::Instant::now();
            kaotik::selftest::run()?;
            println!(
                "OK: SHA-256, AES-256-GCM, ChaCha20/XChaCha20-Poly1305, X25519, HKDF, Argon2id, chaotic layers, \
                 Shamir, ML-KEM-1024+X25519, HQC-256, ML-DSA-87+Ed25519 ({:.1} ms)",
                t.elapsed().as_secs_f64() * 1000.0
            );
            Ok(())
        }
        Commands::CheckPassword { password } => {
            let pwd = Zeroizing::new(get_password(env_password(), password)?);
            let bits = kaotik::password_strength_bits(&pwd);
            match kaotik::validate_password(&pwd) {
                Ok(()) => println!("OK: ~{bits:.0} bits"),
                Err(e) => {
                    println!("WEAK: ~{bits:.0} bits");
                    return Err(e);
                }
            }
            Ok(())
        }
    }
}
