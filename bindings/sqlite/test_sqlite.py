"""SQLite eklentisi: şifreli sütun, bağlam, açık anahtarla yazma ve parola özeti."""
import os, sqlite3, sys, tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "python"))
import kaotik


def connect(path=":memory:"):
    db = sqlite3.connect(path)
    db.enable_load_extension(True)
    db.load_extension(sys.argv[1])
    db.enable_load_extension(False)
    return db


db = connect()
one = lambda sql, *a: db.execute(sql, a).fetchone()[0]


def refused(why, sql, *a):
    try:
        got = one(sql, *a)
    except sqlite3.OperationalError as e:
        assert why in str(e), (why, str(e))
    else:
        raise SystemExit(f"accepted: {sql} -> {got!r}")


key, other = one("SELECT kaotik_keygen()"), one("SELECT kaotik_keygen()")
assert len(key) == 32 and key != other

# Metin, ikili veri ve boş değer; aynı değer iki kez aynı görünmez.
for value in ("çok gizli", b"\x00\xff" * 5000, "", b""):
    raw = value.encode() if isinstance(value, str) else value
    c = one("SELECT kaotik_encrypt(?, ?)", value, key)
    assert one("SELECT kaotik_decrypt(?, ?)", c, key) == raw
    assert c != one("SELECT kaotik_encrypt(?, ?)", value, key)
assert one("SELECT CAST(kaotik_decrypt(kaotik_encrypt('çay', ?1), ?1) AS TEXT)", key) == "çay"

# Bağlam: başka satıra taşınan değer açılmaz.
c = one("SELECT kaotik_encrypt('100', ?, 'hesap:1')", key)
assert one("SELECT kaotik_decrypt(?, ?, 'hesap:1')", c, key) == b"100"
refused("wrong key", "SELECT kaotik_decrypt(?, ?, 'hesap:2')", c, key)
refused("wrong key", "SELECT kaotik_decrypt(?, ?)", c, key)
refused("wrong key", "SELECT kaotik_decrypt(?, ?, 'hesap:1')", c, other)
refused("wrong key", "SELECT kaotik_decrypt(?, ?, 'hesap:1')", c[:-1] + bytes([c[-1] ^ 1]), key)
refused("invalid argument", "SELECT kaotik_encrypt('x', 'kisa')")
refused("BLOB or TEXT", "SELECT kaotik_encrypt(42, ?)", key)

# NULL, SQL'de olduğu gibi NULL kalır.
for sql in ("kaotik_encrypt(NULL, ?)", "kaotik_decrypt(NULL, ?)", "kaotik_encrypt('x', ?, NULL)", "kaotik_verify_password(NULL, ?)"):
    assert one(f"SELECT {sql}", key) is None, sql
assert one("SELECT kaotik_hash_password(NULL)") is None

# Yalnızca yazabilen veritabanı: açık anahtar içeride, gizli anahtar dışarıda. Kütüphaneyle aynı biçim.
sk, pk = kaotik.kem_keypair()
c = one("SELECT kaotik_seal_to('kimlik no', ?, 'kisi:7')", pk)
assert kaotik.open_from(sk, c, b"kisi:7") == b"kimlik no"
assert one("SELECT kaotik_open_from(?, ?, 'kisi:7')", c, sk) == b"kimlik no"
refused("wrong key", "SELECT kaotik_open_from(?, ?, 'kisi:8')", c, sk)
assert kaotik.open(key, one("SELECT kaotik_encrypt('ortak', ?, 'b')", key), b"b") == b"ortak"

# Parola özeti.
h = one("SELECT kaotik_hash_password('parola')")
assert h.startswith("$argon2id$")
assert [one("SELECT kaotik_verify_password(?, ?)", p, h) for p in ("parola", "Parola")] == [1, 0]
assert one("SELECT kaotik_verify_password('parola', 'bozuk')") == 0

# UTF-16 veritabanında da metin UTF-8 olarak şifrelenir; dosyada düz metin bulunmaz.
with tempfile.TemporaryDirectory() as d:
    path = os.path.join(d, "t.db")
    db = connect(path)
    db.execute("PRAGMA encoding = 'UTF-16le'")
    db.execute("CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB)")
    db.executemany("INSERT INTO t VALUES (?1, kaotik_encrypt(?2, ?3, 't:' || ?1))", [(i, f"kestane{i}", key) for i in range(500)])
    db.commit()
    rows = db.execute("SELECT id, CAST(kaotik_decrypt(v, ?, 't:' || id) AS BLOB) FROM t", (key,)).fetchall()
    assert rows == [(i, f"kestane{i}".encode()) for i in range(500)]
    db.close()
    data = open(path, "rb").read()
    assert b"kestane" not in data and "kestane".encode("utf-16le") not in data and key not in data
print("sqlite extension OK")
