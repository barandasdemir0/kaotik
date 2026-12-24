\echo Use "CREATE EXTENSION kaotik" to load this file. \quit

CREATE FUNCTION kaotik_keygen() RETURNS bytea
    AS 'MODULE_PATHNAME', 'kaotik_pg_keygen' LANGUAGE C VOLATILE PARALLEL SAFE;

-- context: bound to the value but not stored in it, e.g. 'patients:42'. A value copied to another
-- row does not open there.
CREATE FUNCTION kaotik_encrypt(data bytea, key bytea, context bytea DEFAULT '') RETURNS bytea
    AS 'MODULE_PATHNAME', 'kaotik_pg_encrypt' LANGUAGE C VOLATILE STRICT PARALLEL SAFE;
CREATE FUNCTION kaotik_decrypt(sealed bytea, key bytea, context bytea DEFAULT '') RETURNS bytea
    AS 'MODULE_PATHNAME', 'kaotik_pg_decrypt' LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;

-- Write-only database: it holds the public key, the secret key stays outside.
CREATE FUNCTION kaotik_seal_to(data bytea, public_key bytea, context bytea DEFAULT '') RETURNS bytea
    AS 'MODULE_PATHNAME', 'kaotik_pg_seal_to' LANGUAGE C VOLATILE STRICT PARALLEL SAFE COST 1000;
CREATE FUNCTION kaotik_open_from(sealed bytea, secret_key bytea, context bytea DEFAULT '') RETURNS bytea
    AS 'MODULE_PATHNAME', 'kaotik_pg_open_from' LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE COST 1000;

CREATE FUNCTION kaotik_hash_password(password text) RETURNS text
    AS 'MODULE_PATHNAME', 'kaotik_pg_hash_password' LANGUAGE C VOLATILE STRICT PARALLEL SAFE COST 1000000;
CREATE FUNCTION kaotik_verify_password(password text, hash text) RETURNS boolean
    AS 'MODULE_PATHNAME', 'kaotik_pg_verify_password' LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE COST 1000000;
