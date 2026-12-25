package kaotik

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"os"
	"strings"
	"testing"
)

func vectors(t *testing.T) map[string][]byte {
	f, err := os.Open("../vectors/interop.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	v := map[string][]byte{}
	s := bufio.NewScanner(f)
	s.Buffer(nil, 1<<20)
	for s.Scan() {
		if l := s.Text(); l != "" && l[0] != '#' {
			name, h, _ := strings.Cut(l, " ")
			if v[name], err = hex.DecodeString(h); err != nil {
				t.Fatal(err)
			}
		}
	}
	return v
}

// must(t)(f()) ya f()'nin değerini verir ya da testi durdurur.
func must[T any](t *testing.T) func(T, error) T {
	return func(x T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
}

func TestInterop(t *testing.T) {
	ok := must[[]byte](t)
	v := vectors(t)
	msg, aad := v["message"], v["aad"]
	pw, hash := string(v["password"]), string(v["password_hash"])
	if !bytes.Equal(ok(Open(v["key"], v["sealed"], aad)), msg) {
		t.Error("open")
	}
	if !bytes.Equal(ok(OpenFrom(v["kem_secret"], v["sealed_to"], aad)), msg) {
		t.Error("open_from")
	}
	if !Verify(v["sign_public"], msg, v["signature"], aad) || Verify(v["sign_public"], append(msg[:len(msg):len(msg)], 0), v["signature"], aad) {
		t.Error("verify")
	}
	if !SlhVerify(v["slh_public"], msg, v["slh_signature"], aad) {
		t.Error("slh_verify")
	}
	if !VerifyPassword(pw, hash) || VerifyPassword(pw+"x", hash) {
		t.Error("verify_password")
	}
	if !bytes.Equal(ok(DecryptWithPassword(v["password_file"], pw)), msg) {
		t.Error("decrypt_with_password")
	}
	if !BatchVerify(v["batch_public"], v["batch_message"], v["batch_header"], v["batch_proof"], aad) ||
		BatchVerify(v["batch_public"], msg, v["batch_header"], v["batch_proof"], aad) {
		t.Error("batch_verify")
	}
	bm := [][]byte{[]byte("blok 7 islem 0"), []byte("blok 7 islem 1"), []byte("blok 7 islem 2")}
	if !BatchVerifyMany(v["batch_public"], bm, v["batch_header"], nil, aad) ||
		!BatchVerifyMany(v["batch_public"], [][]byte{bm[0], bm[2]}, v["batch_header"], v["batch_merged"], aad) ||
		BatchVerifyMany(v["batch_public"], [][]byte{bm[0], bm[1]}, v["batch_header"], v["batch_merged"], aad) {
		t.Error("batch_verify_many")
	}
	if _, err := Open(v["key"], v["sealed"], nil); !errors.Is(err, Error(2)) {
		t.Errorf("open without the aad: %v", err)
	}
}

func TestRoundTrips(t *testing.T) {
	ok := must[[]byte](t)
	msg, aad := []byte("merhaba"), []byte("ctx")
	key := ok(GenerateKey())
	if len(key) != 32 || bytes.Equal(key, ok(GenerateKey())) {
		t.Error("generate_key")
	}
	if !bytes.Equal(ok(Open(key, ok(Seal(key, msg, aad)), aad)), msg) {
		t.Error("seal")
	}
	if got := ok(Open(key, ok(Seal(key, nil, nil)), nil)); len(got) != 0 {
		t.Error("seal empty")
	}
	if _, err := Seal([]byte("short"), msg, nil); !errors.Is(err, Error(1)) {
		t.Errorf("short key: %v", err)
	}
	ks, kp, err := KemKeypair()
	if err != nil || !bytes.Equal(ok(OpenFrom(ks, ok(SealTo(kp, msg, aad)), aad)), msg) {
		t.Error("seal_to", err)
	}
	ss, sp, err := SignKeypair()
	if err != nil || !Verify(sp, msg, ok(Sign(ss, msg, aad)), aad) {
		t.Error("sign", err)
	}
	batch := [][]byte{msg, nil, []byte("a\x00b"), aad}
	bh, bp, err := BatchSign(ss, batch, aad)
	if err != nil || len(bh) != 4728 || len(bp) != len(batch) {
		t.Fatal("batch_sign", err)
	}
	for i, m := range batch {
		if !BatchVerify(sp, m, bh, bp[i], aad) {
			t.Error("batch", i)
		}
	}
	if BatchVerify(sp, batch[0], bh, bp[1], aad) {
		t.Error("batch proof of another message")
	}
	merged := must[[]byte](t)(BatchMerge(bh, [][]byte{bp[1], bp[3]}))
	if len(merged) >= len(bp[1])+len(bp[3]) || !BatchVerifyMany(sp, [][]byte{batch[1], batch[3]}, bh, merged, aad) {
		t.Error("batch_merge")
	}
	if !BatchVerifyMany(sp, batch, bh, nil, aad) || BatchVerifyMany(sp, batch[:3], bh, nil, aad) {
		t.Error("batch all")
	}
	if _, err := BatchMerge(bh, [][]byte{bp[1][:len(bp[1])-1]}); !errors.Is(err, Error(1)) {
		t.Errorf("broken proof: %v", err)
	}
	if _, _, err := BatchSign(ss, nil, aad); !errors.Is(err, Error(1)) {
		t.Errorf("empty batch: %v", err)
	}
	h := must[string](t)(HashPassword("çok gizli"))
	if !VerifyPassword("çok gizli", h) || VerifyPassword("cok gizli", h) {
		t.Error("hash_password")
	}
	if !bytes.Equal(ok(DecryptWithPassword(ok(EncryptWithPassword(msg, "kX9#vL2qT!m8Rz4$wP7n")), "kX9#vL2qT!m8Rz4$wP7n")), msg) {
		t.Error("encrypt_with_password")
	}
}
