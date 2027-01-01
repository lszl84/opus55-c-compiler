# pycc — an ISO C compiler written in Python, targeting macOS arm64

`pycc` is a complete C compiler implemented in pure Python (no dependencies).
It preprocesses, parses and type-checks C and **directly emits native Mach-O
arm64 object files** (its own instruction encoder and object writer — no
external assembler), which are linked with the system `ld`.

It is a drop-in `cc`: it understands the usual gcc/clang command line
(`-c -o -E -I -D -U -include -isystem -M/-MD/-MF/-MT -std= -shared
-dynamiclib -bundle -Wl, -framework ...`), so autoconf, CMake and hand-written
build systems work unchanged (`CC=/path/to/pycc/bin/pycc`).

## Language support

* **C89/C99/C11/C17** fully, most of **C23** (`-std=c23`): `bool/true/false`,
  `nullptr`, `typeof`/`typeof_unqual`, `constexpr` (as const), `auto` inference,
  `[[attributes]]`, `static_assert` without message, digit separators, binary
  literals, `#elifdef/#elifndef`, `__VA_OPT__`, `#embed`/`__has_embed`,
  fixed-underlying-type enums, empty initializers, labels before declarations.
* Full preprocessor: function/object macros with correct hide-set expansion,
  `#`/`##`, variadics (GNU `, ## __VA_ARGS__` too), `__has_include(_next)`,
  `__has_attribute/builtin/feature`, `_Pragma`, `#pragma once/pack/push_macro`,
  include-guard detection, computed includes, `-E`/`-P` output, dependency files.
* Types: all integer types incl. **`__int128`**, `float/double/long double`,
  **`_Complex`** (C99 complex arithmetic), bit-fields (exact Apple/AAPCS layout,
  `#pragma pack`, `packed`, `aligned`), flexible array members, **VLAs**
  (with correct stack reuse on loops/`goto`), `_Alignas/_Alignof`,
  **`_Atomic`** (loads/stores/RMW are really atomic) + `<stdatomic.h>`,
  **`_Thread_local`/`__thread`** (Mach-O TLV), `_Generic`, designated
  initializers (nested chains, GNU ranges), compound literals.
* GNU extensions used by real code: statement expressions, `typeof`,
  `__attribute__` (aligned, packed, weak, alias, visibility, section, used,
  constructor/destructor, cleanup, vector_size, mode, ...), `asm` labels,
  **inline assembly** (operands, constraints, clobbers), computed goto
  (`&&label`, also in static tables), case ranges, `?:` with omitted operand,
  zero-length arrays, GCC **vector extensions**, `__label__`, nested
  designators, `__builtin_*` (expect, constant_p, offsetof, types_compatible_p,
  choose_expr, overflow arithmetic, bswap/clz/ctz/popcount/ffs, isnan/isinf/...,
  va_*, alloca, frame/return address, `__sync_*`/`__atomic_*`, ...).
* Apple arm64 ABI: register/stack argument passing incl. HFAs, small/large
  structs, variadic calls (all variadic args on the stack), x8 indirect results,
  `long double == double`, signed `char`, Mach-O symbol conventions
  (`_` prefix, `$DARWIN_EXTSN` asm labels, GOT for external data, weak refs).

## Verification

Everything below is built **entirely with pycc** and its own test suite run
(`tests/build_projects.sh` reproduces it; `tests/fetch_sources.sh` fetches sources):

| Project | Build | Test suite result |
|---|---|---|
| cJSON | CMake | 19/19 ctest tests pass |
| zlib | configure/make | `make test` OK (static + shared), large round-trips vs system gzip |
| libpng (with pycc-built zlib) | CMake | 41/41 ctest tests pass |
| curl (with pycc-built zlib) | CMake | 1774/1774 runtests.pl tests OK (100%) |
| nginx (pcre2, OpenSSL 3, zlib, http2, mail, stream, threads) | auto/configure | nginx-tests: identical results to a clang-built nginx (all differences are environment/TLS related and fail the same way with clang) |
| PostgreSQL (with `__int128`) | autoconf configure | `make check` **243/243**, isolation **144/144**, contrib regression suites pass |

Compiler test suites:

* TinyCC `tests/tests2`: **117/117** applicable tests pass (3 skipped: ELF-only
  semantics / TinyCC-only extensions).
* TinyCC `tests/tcctest.c`: output identical to clang's.
* TinyCC `tests/pp`: 18/24 (remaining differences are whitespace-only `-E -P` cosmetics).
* GCC `gcc.c-torture/execute`: **~1490/1511** of the tests that pass with clang
  also pass with pycc (remaining: GCC integer `_Complex`, a few exotic vector cases).

Run them with:

    python3 tests/run_tcc_tests.py      # TinyCC tests2
    sh tests/run_tcctest.sh             # TinyCC tcctest.c vs clang
    sh tests/run_pp_tests.sh            # preprocessor tests
    python3 tests/run_torture.py        # gcc torture (differential vs clang)
    bash tests/build_projects.sh        # cJSON zlib libpng curl nginx postgres

## Architecture

| File | Role |
|---|---|
| `pycc/lexer.py` | pp-token lexer (line splicing, `#line` tracking) |
| `pycc/preprocessor.py` | C preprocessor (Prosser expansion with hide sets) |
| `pycc/parser.py` | recursive-descent parser + semantic analysis → typed AST, constant folding, initializers, complex/vector lowering |
| `pycc/ctype.py` | type system, struct layout helpers, HFA classification |
| `pycc/codegen.py` | AArch64 code generation (register-stack allocation over x19–x28/x9–x15, d8–d31), Apple ABI, switch jump tables |
| `pycc/a64.py` | AArch64 instruction encoders |
| `pycc/inline_asm.py` | GCC inline asm (constraint handling, template substitution) |
| `pycc/macho.py` | Mach-O object file writer (sections, symbols, ARM64 relocations) |
| `pycc/driver.py` | gcc-compatible driver, invokes `ld` |
| `pycc/include/` | compiler-provided headers (stdarg, stddef, stdatomic, float, ...) |

The C standard drafts used as reference are in `docs/standards` (N1256, N1570,
N2310, N3220, N3550, N3685).
