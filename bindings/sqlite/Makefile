# Needs: cargo build --release --features ffi --lib   (in the repository root) and sqlite3ext.h
LIBKAOTIK ?= ../../target/release/libkaotik.a
CFLAGS ?= -O2
WARN = -std=c99 -Wall -Wextra -Werror
ifeq ($(shell uname),Darwin)
OUT = kaotik_sqlite.dylib
LINK = -dynamiclib -undefined dynamic_lookup -Wl,-exported_symbol,_sqlite3_kaotiksqlite_init -Wl,-dead_strip
else
OUT = kaotik_sqlite.so
# Only the entry point is exported; the stack stays non-executable (see kaotik.h).
LINK = -shared -Wl,--exclude-libs,ALL -Wl,--gc-sections -Wl,-z,noexecstack -lpthread -ldl -lm
endif

$(OUT): kaotik_sqlite.c $(LIBKAOTIK) ../../include/kaotik.h
	$(CC) $(CFLAGS) $(WARN) -fPIC -fvisibility=hidden -I../../include kaotik_sqlite.c $(LIBKAOTIK) $(LINK) -o $@

check: $(OUT)
	python3 test_sqlite.py ./$(OUT)

clean:
	rm -f kaotik_sqlite.so kaotik_sqlite.dylib
.PHONY: check clean
