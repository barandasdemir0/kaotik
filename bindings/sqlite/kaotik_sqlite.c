/* Kaotik SQLite extension: encrypted columns and password hashes inside SQL.
 * Build and usage: README.md in this directory. */
#include <sqlite3ext.h>
SQLITE_EXTENSION_INIT1
#include "kaotik.h"

typedef struct { const uint8_t *p; size_t n; } Bytes;

/* TEXT is always read as UTF-8 and BLOB as it is. Numbers are refused: they would silently come back
 * as text. Returns 0 after reporting an error. */
static int arg(sqlite3_context *ctx, sqlite3_value *v, Bytes *out) {
    int type = sqlite3_value_type(v);
    if (type != SQLITE_BLOB && type != SQLITE_TEXT) {
        sqlite3_result_error(ctx, "kaotik: arguments must be BLOB or TEXT", -1);
        return 0;
    }
    out->p = type == SQLITE_TEXT ? sqlite3_value_text(v) : sqlite3_value_blob(v);
    out->n = (size_t)sqlite3_value_bytes(v);
    if (!out->p && (out->n || type == SQLITE_TEXT)) {
        sqlite3_result_error_nomem(ctx);
        return 0;
    }
    if (!out->p) out->p = (const uint8_t *)""; /* empty BLOB */
    return 1;
}

static int any_null(int argc, sqlite3_value **argv) {
    for (int i = 0; i < argc; i++)
        if (sqlite3_value_type(argv[i]) == SQLITE_NULL) return 1;
    return 0;
}

static void finish(sqlite3_context *ctx, int32_t rc, KaotikBuf *out, int text) {
    if (rc == KAOTIK_ERR_ARG) sqlite3_result_error(ctx, "kaotik: invalid argument (wrong key length?)", -1);
    else if (rc != KAOTIK_OK) sqlite3_result_error(ctx, "kaotik: wrong key or context, or damaged data", -1);
    else if (text) sqlite3_result_text64(ctx, (const char *)out->ptr, out->len, SQLITE_TRANSIENT, SQLITE_UTF8);
    else sqlite3_result_blob64(ctx, out->ptr, out->len, SQLITE_TRANSIENT);
    kaotik_buf_free(out);
}

typedef int32_t (*Op)(const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t, KaotikBuf *);
static const Op OPS[] = { kaotik_seal, kaotik_open, kaotik_seal_to, kaotik_open_from };

/* f(data, key [, context]); the operation is the function's user data. NULL in, NULL out. */
static void crypt_fn(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    Bytes data, key, aad = { (const uint8_t *)"", 0 };
    KaotikBuf out = { 0, 0 };
    if (any_null(argc, argv)) return;
    if (!arg(ctx, argv[0], &data) || !arg(ctx, argv[1], &key) || (argc == 3 && !arg(ctx, argv[2], &aad))) return;
    Op op = *(const Op *)sqlite3_user_data(ctx);
    finish(ctx, op(key.p, key.n, data.p, data.n, aad.p, aad.n, &out), &out, 0);
}

static void keygen_fn(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    KaotikBuf out = { 0, 0 };
    (void)argc; (void)argv;
    finish(ctx, kaotik_generate_key(&out), &out, 0);
}

static void hash_fn(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    Bytes pw;
    KaotikBuf out = { 0, 0 };
    if (any_null(argc, argv) || !arg(ctx, argv[0], &pw)) return;
    finish(ctx, kaotik_hash_password(pw.p, pw.n, &out), &out, 1);
}

static void verify_fn(sqlite3_context *ctx, int argc, sqlite3_value **argv) {
    Bytes pw, phc;
    if (any_null(argc, argv) || !arg(ctx, argv[0], &pw) || !arg(ctx, argv[1], &phc)) return;
    sqlite3_result_int(ctx, kaotik_verify_password(pw.p, pw.n, phc.p, phc.n) == 1);
}

#ifdef _WIN32
__declspec(dllexport)
#else
__attribute__((visibility("default")))
#endif
int sqlite3_kaotiksqlite_init(sqlite3 *db, char **err, const sqlite3_api_routines *api) {
    static const struct { const char *name; int op, args, flags; } CRYPT[] = {
        { "kaotik_encrypt", 0, 2, 0 },   { "kaotik_encrypt", 0, 3, 0 },
        { "kaotik_decrypt", 1, 2, SQLITE_DETERMINISTIC }, { "kaotik_decrypt", 1, 3, SQLITE_DETERMINISTIC },
        { "kaotik_seal_to", 2, 2, 0 },   { "kaotik_seal_to", 2, 3, 0 },
        { "kaotik_open_from", 3, 2, SQLITE_DETERMINISTIC }, { "kaotik_open_from", 3, 3, SQLITE_DETERMINISTIC },
    };
    int rc = SQLITE_OK;
    SQLITE_EXTENSION_INIT2(api);
    (void)err;
    for (size_t i = 0; i < sizeof CRYPT / sizeof *CRYPT && rc == SQLITE_OK; i++)
        rc = sqlite3_create_function_v2(db, CRYPT[i].name, CRYPT[i].args, SQLITE_UTF8 | CRYPT[i].flags,
                                        (void *)&OPS[CRYPT[i].op], crypt_fn, 0, 0, 0);
    if (rc == SQLITE_OK) rc = sqlite3_create_function_v2(db, "kaotik_keygen", 0, SQLITE_UTF8, 0, keygen_fn, 0, 0, 0);
    if (rc == SQLITE_OK) rc = sqlite3_create_function_v2(db, "kaotik_hash_password", 1, SQLITE_UTF8, 0, hash_fn, 0, 0, 0);
    if (rc == SQLITE_OK)
        rc = sqlite3_create_function_v2(db, "kaotik_verify_password", 2, SQLITE_UTF8 | SQLITE_DETERMINISTIC, 0, verify_fn, 0, 0, 0);
    return rc;
}
