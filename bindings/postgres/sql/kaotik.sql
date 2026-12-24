CREATE EXTENSION kaotik;
CREATE TABLE k AS SELECT kaotik_keygen() AS a, kaotik_keygen() AS b;
SELECT length(a), a <> b AS differ FROM k;
-- Round trip, fresh randomness, empty value.
SELECT convert_from(kaotik_decrypt(kaotik_encrypt('çay', a), a), 'UTF8') FROM k;
SELECT kaotik_encrypt('x', a) <> kaotik_encrypt('x', a) AS differ, kaotik_decrypt(kaotik_encrypt('', a), a) = '' AS empty FROM k;
-- A value is bound to its row.
CREATE TABLE t (id int PRIMARY KEY, v bytea);
INSERT INTO t SELECT i, kaotik_encrypt(convert_to('kestane' || i, 'UTF8'), a, convert_to('t:' || i, 'UTF8')) FROM k, generate_series(1, 500) i;
SELECT count(*) FROM t, k WHERE convert_from(kaotik_decrypt(v, a, convert_to('t:' || id, 'UTF8')), 'UTF8') = 'kestane' || id;
SELECT count(*) FROM t WHERE position('kestane'::bytea IN v) > 0;
SELECT kaotik_decrypt(v, a, 't:2') FROM t, k WHERE id = 1;
SELECT kaotik_decrypt(v, b, 't:1') FROM t, k WHERE id = 1;
SELECT kaotik_decrypt(set_byte(v, 30, get_byte(v, 30) # 1), a, 't:1') FROM t, k WHERE id = 1;
SELECT kaotik_encrypt('x', 'short');
SELECT kaotik_seal_to('x', 'short');
-- Large (compressed and out-of-line) values.
CREATE TABLE big AS SELECT kaotik_encrypt(convert_to(repeat('kaotik', 500000), 'UTF8'), a) AS v FROM k;
SELECT kaotik_decrypt(v, a) = convert_to(repeat('kaotik', 500000), 'UTF8') AS same FROM big, k;
-- JIT-compiled queries.
SET jit_above_cost = 0; SET jit_inline_above_cost = 0; SET jit_optimize_above_cost = 0;
SELECT count(kaotik_decrypt(v, a, convert_to('t:' || id, 'UTF8'))) FROM t, k;
RESET ALL;
-- NULL stays NULL.
SELECT kaotik_encrypt(NULL, a) IS NULL AS n1, kaotik_decrypt(NULL, a) IS NULL AS n2, kaotik_encrypt('x', a, NULL) IS NULL AS n3 FROM k;
-- Password hashes.
CREATE TABLE u AS SELECT kaotik_hash_password('parola') AS h;
SELECT h LIKE '$argon2id$%' AS phc, kaotik_verify_password('parola', h) AS good, kaotik_verify_password('Parola', h) AS bad,
       kaotik_verify_password('parola', 'broken') AS broken FROM u;
