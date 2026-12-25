// Package kaotik, Kaotik C kitaplığının Go bağlamasıdır (cgo, ek modül yok).
//
// Önce kitaplığı derleyin: cargo build --release --features ffi --lib. Varsayılan olarak
// target/release/libkaotik.a durağan bağlanır; başka bir yer için CGO_LDFLAGS verin.
package kaotik

/*
#cgo CFLAGS: -I${SRCDIR}/../../include
#cgo linux LDFLAGS: ${SRCDIR}/../../target/release/libkaotik.a -lm -ldl -lpthread -Wl,-z,noexecstack
#cgo darwin LDFLAGS: ${SRCDIR}/../../target/release/libkaotik.a -framework Security -framework CoreFoundation
#cgo windows LDFLAGS: ${SRCDIR}/../../target/release/libkaotik.a -lws2_32 -luserenv -lntdll -lbcrypt
#include <stdlib.h>
#include <string.h>
#include "kaotik.h"
*/
import "C"

import (
	"encoding/binary"
	"fmt"
	"unsafe"
)

// Error, kitaplığın dönüş kodudur: 1 geçersiz argüman, 2 şifre çözme / doğrulama hatası, 3 iç hata.
type Error int

func (e Error) Error() string {
	switch e {
	case 1:
		return "kaotik: invalid argument"
	case 2:
		return "kaotik: crypto/authentication failure"
	}
	return fmt.Sprintf("kaotik: internal error (%d)", int(e))
}

func ptr(b []byte) (*C.uint8_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

func take(b *C.KaotikBuf) []byte {
	defer C.kaotik_buf_free(b)
	if b.len == 0 {
		return []byte{}
	}
	return C.GoBytes(unsafe.Pointer(b.ptr), C.int(b.len))
}

func result(rc C.int32_t, bufs ...*C.KaotikBuf) ([][]byte, error) {
	if rc != 0 {
		for _, b := range bufs {
			C.kaotik_buf_free(b)
		}
		return nil, Error(rc)
	}
	out := make([][]byte, len(bufs))
	for i, b := range bufs {
		out[i] = take(b)
	}
	return out, nil
}

type op3 func(*C.uint8_t, C.size_t, *C.uint8_t, C.size_t, *C.uint8_t, C.size_t, *C.KaotikBuf) C.int32_t

func call3(f op3, a, b, c []byte) ([]byte, error) {
	var o C.KaotikBuf
	pa, la := ptr(a)
	pb, lb := ptr(b)
	pc, lc := ptr(c)
	r, err := result(f(pa, la, pb, lb, pc, lc, &o), &o)
	if err != nil {
		return nil, err
	}
	return r[0], nil
}

func pair(f func(*C.KaotikBuf, *C.KaotikBuf) C.int32_t) (secret, public []byte, err error) {
	var s, p C.KaotikBuf
	r, err := result(f(&s, &p), &s, &p)
	if err != nil {
		return nil, nil, err
	}
	return r[0], r[1], nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// GenerateKey, 32 baytlık rastgele anahtar üretir.
func GenerateKey() ([]byte, error) {
	var o C.KaotikBuf
	r, err := result(C.kaotik_generate_key(&o), &o)
	if err != nil {
		return nil, err
	}
	return r[0], nil
}

// Seal, XChaCha20-Poly1305 ile şifreler. aad şifrelenmez ama doğrulanır; açarken aynısı verilmeli.
func Seal(key, msg, aad []byte) ([]byte, error) {
	return call3(func(a *C.uint8_t, al C.size_t, b *C.uint8_t, bl C.size_t, c *C.uint8_t, cl C.size_t, o *C.KaotikBuf) C.int32_t {
		return C.kaotik_seal(a, al, b, bl, c, cl, o)
	}, key, msg, aad)
}

// Open, Seal çıktısını açar.
func Open(key, sealed, aad []byte) ([]byte, error) {
	return call3(func(a *C.uint8_t, al C.size_t, b *C.uint8_t, bl C.size_t, c *C.uint8_t, cl C.size_t, o *C.KaotikBuf) C.int32_t {
		return C.kaotik_open(a, al, b, bl, c, cl, o)
	}, key, sealed, aad)
}

// KemKeypair, X25519 + ML-KEM-1024 anahtar çifti üretir.
func KemKeypair() (secret, public []byte, err error) {
	return pair(func(s, p *C.KaotikBuf) C.int32_t { return C.kaotik_kem_keypair(s, p) })
}

// SealTo, alıcının açık anahtarına şifreler.
func SealTo(public, msg, aad []byte) ([]byte, error) {
	return call3(func(a *C.uint8_t, al C.size_t, b *C.uint8_t, bl C.size_t, c *C.uint8_t, cl C.size_t, o *C.KaotikBuf) C.int32_t {
		return C.kaotik_seal_to(a, al, b, bl, c, cl, o)
	}, public, msg, aad)
}

// OpenFrom, SealTo çıktısını gizli anahtarla açar.
func OpenFrom(secret, sealed, aad []byte) ([]byte, error) {
	return call3(func(a *C.uint8_t, al C.size_t, b *C.uint8_t, bl C.size_t, c *C.uint8_t, cl C.size_t, o *C.KaotikBuf) C.int32_t {
		return C.kaotik_open_from(a, al, b, bl, c, cl, o)
	}, secret, sealed, aad)
}

// SignKeypair, Ed25519 + ML-DSA-87 anahtar çifti üretir.
func SignKeypair() (secret, public []byte, err error) {
	return pair(func(s, p *C.KaotikBuf) C.int32_t { return C.kaotik_sign_keypair(s, p) })
}

// Sign, mesajı imzalar; ctx imzayı bir amaca bağlar.
func Sign(secret, msg, ctx []byte) ([]byte, error) {
	return call3(func(a *C.uint8_t, al C.size_t, b *C.uint8_t, bl C.size_t, c *C.uint8_t, cl C.size_t, o *C.KaotikBuf) C.int32_t {
		return C.kaotik_sign(a, al, b, bl, c, cl, o)
	}, secret, msg, ctx)
}

// Verify, iki imzanın da (Ed25519 ve ML-DSA-87) geçerli olduğunu denetler.
func Verify(public, msg, sig, ctx []byte) bool {
	pk, lk := ptr(public)
	pm, lm := ptr(msg)
	pc, lc := ptr(ctx)
	ps, ls := ptr(sig)
	return C.kaotik_verify(pk, lk, pm, lm, pc, lc, ps, ls) == 1
}

// SlhKeypair, SLH-DSA anahtar çifti üretir (yalnızca özet işlevine dayanır).
func SlhKeypair() (secret, public []byte, err error) {
	return pair(func(s, p *C.KaotikBuf) C.int32_t { return C.kaotik_slh_keypair(s, p) })
}

// SlhSign, SLH-DSA ile imzalar (yavaştır).
func SlhSign(secret, msg, ctx []byte) ([]byte, error) {
	return call3(func(a *C.uint8_t, al C.size_t, b *C.uint8_t, bl C.size_t, c *C.uint8_t, cl C.size_t, o *C.KaotikBuf) C.int32_t {
		return C.kaotik_slh_sign(a, al, b, bl, c, cl, o)
	}, secret, msg, ctx)
}

// SlhVerify, SLH-DSA imzasını denetler.
func SlhVerify(public, msg, sig, ctx []byte) bool {
	pk, lk := ptr(public)
	pm, lm := ptr(msg)
	pc, lc := ptr(ctx)
	ps, ls := ptr(sig)
	return C.kaotik_slh_verify(pk, lk, pm, lm, pc, lc, ps, ls) == 1
}

// cArray, bayt dizilerini C belleğine koyar (Go göstericisi içeren Go belleği C'ye verilemez, cgo
// kuralı). Dönen işlev belleği sıfırlayıp bırakır.
func cArray(items [][]byte) (**C.uint8_t, *C.size_t, C.size_t, func()) {
	n := len(items)
	ptrs := (*[1 << 20]*C.uint8_t)(C.calloc(C.size_t(max(n, 1)), C.size_t(unsafe.Sizeof(uintptr(0)))))
	lens := (*[1 << 20]C.size_t)(C.calloc(C.size_t(max(n, 1)), C.size_t(unsafe.Sizeof(C.size_t(0)))))
	for i, m := range items {
		if len(m) > 0 {
			ptrs[i] = (*C.uint8_t)(C.CBytes(m))
		}
		lens[i] = C.size_t(len(m))
	}
	return &ptrs[0], &lens[0], C.size_t(n), func() {
		for i, m := range items {
			if len(m) > 0 {
				C.memset(unsafe.Pointer(ptrs[i]), 0, C.size_t(len(m)))
				C.free(unsafe.Pointer(ptrs[i]))
			}
		}
		C.free(unsafe.Pointer(ptrs))
		C.free(unsafe.Pointer(lens))
	}
}

// BatchSign, mesajları tek hibrit imzayla imzalar: ortak başlık ve mesajların sırasıyla kanıtları.
func BatchSign(secret []byte, msgs [][]byte, ctx []byte) (header []byte, proofs [][]byte, err error) {
	if len(msgs) > 1<<20 {
		return nil, nil, Error(1)
	}
	pm, lm, n, done := cArray(msgs)
	defer done()
	var h, p C.KaotikBuf
	pk, lk := ptr(secret)
	pc, lc := ptr(ctx)
	r, err := result(C.kaotik_batch_sign(pk, lk, pm, lm, n, pc, lc, &h, &p), &h, &p)
	if err != nil {
		return nil, nil, err
	}
	blob := r[1]
	for len(blob) >= 4 {
		k := int(binary.BigEndian.Uint32(blob))
		proofs = append(proofs, blob[4:4+k])
		blob = blob[4+k:]
	}
	return r[0], proofs, nil
}

// BatchVerifyMany, birkaç mesajı birleşik kanıtla; proof boşsa toplu işin bütün mesajlarını
// (imzalandıkları sırayla) kanıtsız doğrular.
func BatchVerifyMany(public []byte, msgs [][]byte, header, proof, ctx []byte) bool {
	if len(msgs) > 1<<20 {
		return false
	}
	pm, lm, n, done := cArray(msgs)
	defer done()
	pk, lk := ptr(public)
	pc, lc := ptr(ctx)
	ph, lh := ptr(header)
	pp, lp := ptr(proof)
	return C.kaotik_batch_verify_many(pk, lk, pm, lm, n, pc, lc, ph, lh, pp, lp) == 1
}

// BatchMerge, aynı toplu işin kanıtlarını tek kanıtta birleştirir (ortak düğümler bir kez).
func BatchMerge(header []byte, proofs [][]byte) ([]byte, error) {
	if len(proofs) > 1<<20 {
		return nil, Error(1)
	}
	pp, lp, n, done := cArray(proofs)
	defer done()
	var o C.KaotikBuf
	ph, lh := ptr(header)
	r, err := result(C.kaotik_batch_merge(ph, lh, pp, lp, n, &o), &o)
	if err != nil {
		return nil, err
	}
	return r[0], nil
}

// BatchVerify, mesajın bu başlığın toplu işinde, bu kanıtla imzalandığını denetler.
func BatchVerify(public, msg, header, proof, ctx []byte) bool {
	pk, lk := ptr(public)
	pm, lm := ptr(msg)
	pc, lc := ptr(ctx)
	ph, lh := ptr(header)
	pp, lp := ptr(proof)
	return C.kaotik_batch_verify(pk, lk, pm, lm, pc, lc, ph, lh, pp, lp) == 1
}

// HashPassword, Argon2id PHC dizesi üretir.
func HashPassword(password string) (string, error) {
	pw := []byte(password)
	defer wipe(pw)
	var o C.KaotikBuf
	p, l := ptr(pw)
	r, err := result(C.kaotik_hash_password(p, l, &o), &o)
	if err != nil {
		return "", err
	}
	return string(r[0]), nil
}

// VerifyPassword, parolanın özete uyduğunu denetler.
func VerifyPassword(password, hash string) bool {
	pw, h := []byte(password), []byte(hash)
	defer wipe(pw)
	p, l := ptr(pw)
	ph, lh := ptr(h)
	return C.kaotik_verify_password(p, l, ph, lh) == 1
}

// EncryptWithPassword, Argon2id + AES-256-GCM ile şifreler.
func EncryptWithPassword(data []byte, password string) ([]byte, error) {
	pw := []byte(password)
	defer wipe(pw)
	var o C.KaotikBuf
	pd, ld := ptr(data)
	p, l := ptr(pw)
	r, err := result(C.kaotik_encrypt_aes(pd, ld, p, l, &o), &o)
	if err != nil {
		return nil, err
	}
	return r[0], nil
}

// DecryptWithPassword, EncryptWithPassword çıktısını açar.
func DecryptWithPassword(data []byte, password string) ([]byte, error) {
	pw := []byte(password)
	defer wipe(pw)
	var o C.KaotikBuf
	pd, ld := ptr(data)
	p, l := ptr(pw)
	r, err := result(C.kaotik_decrypt_aes(pd, ld, p, l, &o), &o)
	if err != nil {
		return nil, err
	}
	return r[0], nil
}
