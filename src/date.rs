//! Takvim günü ↔ UNIX gün numarası (Howard Hinnant'ın algoritmaları; proleptik Gregoryen).
//! Anahtar son kullanma tarihleri için. Gidiş-dönüş doğruluğu Kani ile kanıtlanır.

/// `y-m-d` → 1970-01-01'den beri gün. Geçersiz ay/gün için `None` (ayın gün sayısı denetlenir).
pub fn days_from_civil(y: i32, m: u32, d: u32) -> Option<i64> {
    if !(1..=12).contains(&m) || d == 0 || d > days_in_month(y, m) {
        return None;
    }
    let y = i64::from(y) - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = i64::from(if m > 2 { m - 3 } else { m + 9 });
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// Gün numarası → (yıl, ay, gün).
pub fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    ((yoe + era * 400 + i64::from(m <= 2)) as i32, m, d)
}

fn days_in_month(y: i32, m: u32) -> u32 {
    match m {
        2 if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_dates_and_roundtrip() {
        assert_eq!(days_from_civil(1970, 1, 1), Some(0));
        assert_eq!(days_from_civil(2000, 3, 1), Some(11_017));
        assert_eq!(days_from_civil(2026, 12, 17), Some(20_804));
        assert_eq!(days_from_civil(2024, 2, 29), Some(19_782));
        assert_eq!(days_from_civil(2023, 2, 29), None);
        assert_eq!(days_from_civil(2026, 4, 31), None);
        // Ay ve gün sınırları.
        for (m, d) in [(0, 1), (13, 1), (1, 0), (12, 32), (2, 30)] {
            assert_eq!(days_from_civil(2024, m, d), None, "{m}-{d}");
        }
        assert_eq!(days_from_civil(2024, 12, 31), Some(20_088));
        // Yüzyıl kuralı: 1900 ve 2100 artık değil, 2000 ve 2400 artık.
        assert_eq!(days_from_civil(1900, 2, 29), None);
        assert_eq!(days_from_civil(2100, 2, 29), None);
        assert_eq!(days_from_civil(2000, 2, 29), Some(11_016));
        // 400 yıllık dönemin son günü (2400-02-29) ve ertesi; gün sayıları Python datetime ile aynı.
        let last = days_from_civil(2400, 2, 29).unwrap();
        assert_eq!((last, civil_from_days(last), civil_from_days(last + 1)), (157_113, (2400, 2, 29), (2400, 3, 1)));
        for d in (0..2_932_897).step_by(97) {
            let (y, m, dd) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, dd), Some(d), "{d}");
        }
    }
}

#[cfg(kani)]
mod verification {
    use super::*;

    /// 1970–9999 arasındaki her gün için: gün → tarih → gün aynıdır ve tarih geçerlidir.
    #[kani::proof]
    fn civil_roundtrip() {
        let d: i64 = kani::any();
        kani::assume((0..=2_932_896).contains(&d));
        let (y, m, dd) = civil_from_days(d);
        assert!((1..=12).contains(&m) && (1..=31).contains(&dd));
        assert_eq!(days_from_civil(y, m, dd), Some(d));
    }

    /// Her girdi için panik ya da taşma yok.
    #[kani::proof]
    fn from_civil_never_panics() {
        let y: i32 = kani::any();
        let _ = days_from_civil(y, kani::any(), kani::any());
    }
}
