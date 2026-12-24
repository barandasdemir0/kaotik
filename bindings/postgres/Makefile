# Needs: cargo build --release --features ffi --lib   (in the repository root) and the server headers
MODULE_big = kaotik_pg
OBJS = kaotik_pg.o
EXTENSION = kaotik
DATA = kaotik--0.1.sql
REGRESS = kaotik
LIBKAOTIK ?= ../../target/release/libkaotik.a
PG_CPPFLAGS = -I../../include
SHLIB_LINK = $(LIBKAOTIK)
ifeq ($(shell uname),Linux)
SHLIB_LINK += -Wl,--exclude-libs,ALL -Wl,--gc-sections -Wl,-z,noexecstack -lpthread -ldl -lm
endif
# No JIT bitcode: inlined code could not reach the library symbols hidden in this module.
override with_llvm = no
PG_CONFIG ?= pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)
