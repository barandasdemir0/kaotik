/* Kaotik PostgreSQL extension: encrypted columns and password hashes inside SQL.
 * Build and usage: README.md in this directory. */
#include "postgres.h"
#include "fmgr.h"
#include "utils/builtins.h"
#include "utils/memutils.h"
#if PG_VERSION_NUM >= 160000
#include "varatt.h" /* moved out of postgres.h */
#endif
#include "kaotik.h"

PG_MODULE_MAGIC;

/* Copies a library buffer into a bytea/text datum. The buffer is wiped before any error is raised:
 * ereport() does not return. */
static struct varlena *finish(int32 rc, KaotikBuf *buf)
{
    struct varlena *out = NULL;
    bool fits = buf->len <= MaxAllocSize - VARHDRSZ;

    if (rc == KAOTIK_OK && fits)
        out = palloc_extended(buf->len + VARHDRSZ, MCXT_ALLOC_NO_OOM);
    if (out)
    {
        SET_VARSIZE(out, buf->len + VARHDRSZ);
        memcpy(VARDATA(out), buf->ptr, buf->len);
    }
    kaotik_buf_free(buf);
    if (rc == KAOTIK_ERR_ARG)
        ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE), errmsg("kaotik: invalid argument (wrong key length?)")));
    if (rc != KAOTIK_OK)
        ereport(ERROR, (errcode(ERRCODE_DATA_EXCEPTION), errmsg("kaotik: wrong key or context, or damaged data")));
    if (!fits)
        ereport(ERROR, (errcode(ERRCODE_PROGRAM_LIMIT_EXCEEDED), errmsg("kaotik: value too large")));
    if (!out)
        ereport(ERROR, (errcode(ERRCODE_OUT_OF_MEMORY), errmsg("out of memory")));
    return out;
}

#define BYTES(v) (const uint8_t *) VARDATA_ANY(v), VARSIZE_ANY_EXHDR(v)

/* f(data bytea, key bytea, context bytea) */
#define CRYPT_FUNCTION(name, op) \
    PG_FUNCTION_INFO_V1(name); \
    Datum name(PG_FUNCTION_ARGS) \
    { \
        bytea *data = PG_GETARG_BYTEA_PP(0), *key = PG_GETARG_BYTEA_PP(1), *context = PG_GETARG_BYTEA_PP(2); \
        KaotikBuf buf = {NULL, 0}; \
        int32 rc = op(BYTES(key), BYTES(data), BYTES(context), &buf); \
        PG_RETURN_BYTEA_P(finish(rc, &buf)); \
    }

CRYPT_FUNCTION(kaotik_pg_encrypt, kaotik_seal)
CRYPT_FUNCTION(kaotik_pg_decrypt, kaotik_open)
CRYPT_FUNCTION(kaotik_pg_seal_to, kaotik_seal_to)
CRYPT_FUNCTION(kaotik_pg_open_from, kaotik_open_from)

PG_FUNCTION_INFO_V1(kaotik_pg_keygen);
Datum kaotik_pg_keygen(PG_FUNCTION_ARGS)
{
    KaotikBuf buf = {NULL, 0};
    int32 rc = kaotik_generate_key(&buf);

    PG_RETURN_BYTEA_P(finish(rc, &buf));
}

PG_FUNCTION_INFO_V1(kaotik_pg_hash_password);
Datum kaotik_pg_hash_password(PG_FUNCTION_ARGS)
{
    text *pw = PG_GETARG_TEXT_PP(0);
    KaotikBuf buf = {NULL, 0};
    int32 rc = kaotik_hash_password(BYTES(pw), &buf);

    PG_RETURN_TEXT_P(finish(rc, &buf));
}

PG_FUNCTION_INFO_V1(kaotik_pg_verify_password);
Datum kaotik_pg_verify_password(PG_FUNCTION_ARGS)
{
    text *pw = PG_GETARG_TEXT_PP(0), *phc = PG_GETARG_TEXT_PP(1);

    PG_RETURN_BOOL(kaotik_verify_password(BYTES(pw), BYTES(phc)) == 1);
}
