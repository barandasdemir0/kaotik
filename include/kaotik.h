/* Kaotik C ABI — build: cargo build --release --features ffi
 * Link: libkaotik.{so,dylib,a} / kaotik.dll
 * Static linking on Linux: add -Wl,-z,noexecstack (the bundled ML-KEM assembly does not mark the
 * stack non-executable, so without it the linked program gets an executable stack).
 *
 * Memory: every output is a KaotikBuf allocated by the library.
 * Always release it with kaotik_buf_free() (contents are zeroed first). A call overwrites its
 * output KaotikBuf without freeing it: free a buffer before passing it again. Functions with two
 * outputs reject the same KaotikBuf for both (return 1).
 * Input lengths must not exceed PTRDIFF_MAX. A session or group handle must not be used from two
 * threads at the same time (different handles are independent).
 * Stack: signing and sessions need up to 340 KiB, everything else less. Give threads with small
 * stacks (musl default: 128 KiB) at least 512 KiB. Chips: see embedded/README.md.
 * Password files: the kaotik CLI extends the password with a context suffix before key
 * derivation (FORMAT.md section 1), so CLI files and kaotik_encrypt_aes
 * output do not open each other unless the caller applies the same transform.
 * Return codes: 0 OK, 1 bad argument, 2 crypto/auth failure, 3 internal panic.
 * On any error every output is left empty ({NULL, 0} / NULL handle), so freeing it is safe.
 * kaotik_verify / kaotik_slh_verify / kaotik_verify_password return 1 = valid, 0 = invalid or
 * any error, and nothing else.
 * kaotik_verify_file is different: it returns a return code (0 = valid file structure; the content
 * is not authenticated, only decryption does that).
 */
#ifndef KAOTIK_H
#define KAOTIK_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KAOTIK_OK         0
#define KAOTIK_ERR_ARG    1
#define KAOTIK_ERR_CRYPTO 2
#define KAOTIK_ERR_PANIC  3

typedef struct { uint8_t *ptr; size_t len; } KaotikBuf;

void    kaotik_buf_free(KaotikBuf *buf);

/* Symmetric: XChaCha20-Poly1305, 32-byte key */
int32_t kaotik_generate_key(KaotikBuf *out);
int32_t kaotik_seal(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len,
                    const uint8_t *aad, size_t aad_len, KaotikBuf *out);
int32_t kaotik_open(const uint8_t *key, size_t key_len, const uint8_t *sealed, size_t sealed_len,
                    const uint8_t *aad, size_t aad_len, KaotikBuf *out);

/* Password-based data encryption (Argon2id + AES-256-GCM, Kaotik file format) */
int32_t kaotik_encrypt_aes(const uint8_t *plain, size_t plain_len,
                           const uint8_t *password, size_t password_len, KaotikBuf *out);
int32_t kaotik_decrypt_aes(const uint8_t *cipher, size_t cipher_len,
                           const uint8_t *password, size_t password_len, KaotikBuf *out);
int32_t kaotik_verify_file(const uint8_t *data, size_t data_len);

/* Login password hashing (Argon2id PHC string) */
int32_t kaotik_hash_password(const uint8_t *password, size_t password_len, KaotikBuf *phc_out);
int32_t kaotik_verify_password(const uint8_t *password, size_t password_len,
                               const uint8_t *phc, size_t phc_len);

/* Hybrid KEM: X25519 + ML-KEM-1024 */
int32_t kaotik_kem_keypair(KaotikBuf *secret_out, KaotikBuf *public_out);
int32_t kaotik_kem_encapsulate(const uint8_t *public_key, size_t public_len,
                               KaotikBuf *ciphertext_out, KaotikBuf *shared_out);
int32_t kaotik_kem_decapsulate(const uint8_t *secret_key, size_t secret_len,
                               const uint8_t *ciphertext, size_t ciphertext_len, KaotikBuf *shared_out);
int32_t kaotik_seal_to(const uint8_t *public_key, size_t public_len, const uint8_t *msg, size_t msg_len,
                       const uint8_t *aad, size_t aad_len, KaotikBuf *out);
int32_t kaotik_open_from(const uint8_t *secret_key, size_t secret_len, const uint8_t *sealed, size_t sealed_len,
                         const uint8_t *aad, size_t aad_len, KaotikBuf *out);

/* Hybrid signatures: Ed25519 + ML-DSA-87 (both must verify) */
int32_t kaotik_sign_keypair(KaotikBuf *secret_out, KaotikBuf *public_out);
int32_t kaotik_sign(const uint8_t *secret_key, size_t secret_len, const uint8_t *msg, size_t msg_len,
                    const uint8_t *ctx, size_t ctx_len, KaotikBuf *sig_out);
int32_t kaotik_verify(const uint8_t *public_key, size_t public_len, const uint8_t *msg, size_t msg_len,
                      const uint8_t *ctx, size_t ctx_len, const uint8_t *sig, size_t sig_len);

/* Batch signatures: many messages under ONE hybrid signature (Merkle tree, SHA-512 nodes).
 * header_out (4728 bytes) is shared by the batch; proofs_out holds one proof per message, in order,
 * each as a 4-byte big-endian length and the proof (at most 4 + 64 * ceil(log2 count) bytes).
 * 1 <= count <= 1048576. The verify functions return 1 = valid, 0 = invalid, like kaotik_verify.
 * kaotik_batch_verify_many checks several messages against one merged proof (kaotik_batch_merge
 * writes shared nodes once), or, with proof_len 0, ALL messages of the batch in signing order
 * with no proof at all. */
int32_t kaotik_batch_sign(const uint8_t *secret_key, size_t secret_len,
                          const uint8_t *const *msgs, const size_t *msg_lens, size_t count,
                          const uint8_t *ctx, size_t ctx_len, KaotikBuf *header_out, KaotikBuf *proofs_out);
int32_t kaotik_batch_verify(const uint8_t *public_key, size_t public_len, const uint8_t *msg, size_t msg_len,
                            const uint8_t *ctx, size_t ctx_len, const uint8_t *header, size_t header_len,
                            const uint8_t *proof, size_t proof_len);
int32_t kaotik_batch_verify_many(const uint8_t *public_key, size_t public_len,
                                 const uint8_t *const *msgs, const size_t *msg_lens, size_t count,
                                 const uint8_t *ctx, size_t ctx_len, const uint8_t *header, size_t header_len,
                                 const uint8_t *proof, size_t proof_len);
int32_t kaotik_batch_merge(const uint8_t *header, size_t header_len,
                           const uint8_t *const *proofs, const size_t *proof_lens, size_t count, KaotikBuf *out);

/* Hash-only signatures: SLH-DSA-SHAKE-256s (FIPS 205) — for long-lived root identities */
int32_t kaotik_slh_keypair(KaotikBuf *secret_out, KaotikBuf *public_out);
int32_t kaotik_slh_sign(const uint8_t *secret_key, size_t secret_len, const uint8_t *msg, size_t msg_len,
                        const uint8_t *ctx, size_t ctx_len, KaotikBuf *sig_out);
int32_t kaotik_slh_verify(const uint8_t *public_key, size_t public_len, const uint8_t *msg, size_t msg_len,
                          const uint8_t *ctx, size_t ctx_len, const uint8_t *sig, size_t sig_len);

/* Post-quantum Double Ratchet chat sessions (opaque handle) */
typedef struct KaotikSession KaotikSession;
int32_t kaotik_prekey_bundle(const uint8_t *identity_secret, size_t identity_len,
                             KaotikBuf *bundle_out, KaotikBuf *prekey_secret_out);
/* The bundle's owner (its hybrid verifying key). initiate checks only that the bundle is signed by
 * the identity inside it: compare this with your contact's key first, or the server can swap it. */
int32_t kaotik_prekey_bundle_identity(const uint8_t *bundle, size_t bundle_len, KaotikBuf *identity_out);
int32_t kaotik_session_initiate(const uint8_t *identity_secret, size_t identity_len,
                                const uint8_t *bundle, size_t bundle_len,
                                KaotikSession **session_out, KaotikBuf *init_out);
int32_t kaotik_session_respond(const uint8_t *identity_secret, size_t identity_len,
                               const uint8_t *prekey_secret, size_t prekey_len,
                               const uint8_t *init, size_t init_len,
                               KaotikSession **session_out, KaotikBuf *peer_identity_out);
int32_t kaotik_session_encrypt(KaotikSession *s, const uint8_t *msg, size_t msg_len,
                               const uint8_t *aad, size_t aad_len, KaotikBuf *out);
int32_t kaotik_session_decrypt(KaotikSession *s, const uint8_t *msg, size_t msg_len,
                               const uint8_t *aad, size_t aad_len, KaotikBuf *out);
int32_t kaotik_session_export(const KaotikSession *s, const uint8_t *storage_key, size_t key_len, KaotikBuf *out);
int32_t kaotik_session_import(const uint8_t *storage_key, size_t key_len, const uint8_t *blob, size_t blob_len,
                              KaotikSession **session_out);
void    kaotik_session_free(KaotikSession *s);

/* Group chat (Sender Keys + hybrid signatures). Send the distribution blob to each member
 * over a pairwise ratchet session; re-create the sender after a member leaves. */
typedef struct KaotikGroupSender KaotikGroupSender;
typedef struct KaotikGroupReceiver KaotikGroupReceiver;
int32_t kaotik_group_sender_new(const uint8_t *group_id, size_t group_id_len, KaotikGroupSender **sender_out);
int32_t kaotik_group_sender_distribution(const KaotikGroupSender *s, KaotikBuf *out);
int32_t kaotik_group_encrypt(KaotikGroupSender *s, const uint8_t *msg, size_t msg_len, KaotikBuf *out);
int32_t kaotik_group_sender_export(const KaotikGroupSender *s, const uint8_t *storage_key, size_t key_len, KaotikBuf *out);
int32_t kaotik_group_sender_import(const uint8_t *storage_key, size_t key_len, const uint8_t *blob, size_t blob_len,
                                   KaotikGroupSender **sender_out);
void    kaotik_group_sender_free(KaotikGroupSender *s);
int32_t kaotik_group_receiver_new(const uint8_t *distribution, size_t distribution_len, KaotikGroupReceiver **receiver_out);
int32_t kaotik_group_decrypt(KaotikGroupReceiver *r, const uint8_t *msg, size_t msg_len, KaotikBuf *out);
int32_t kaotik_group_receiver_export(const KaotikGroupReceiver *r, const uint8_t *storage_key, size_t key_len, KaotikBuf *out);
int32_t kaotik_group_receiver_import(const uint8_t *storage_key, size_t key_len, const uint8_t *blob, size_t blob_len,
                                     KaotikGroupReceiver **receiver_out);
void    kaotik_group_receiver_free(KaotikGroupReceiver *r);

#ifdef __cplusplus
}
#endif
#endif /* KAOTIK_H */
