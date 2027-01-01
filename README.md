# pycc — an ISO C compiler in Python for macOS/arm64

`pycc` is a C compiler written in pure Python. It preprocesses, parses and
compiles C (C99/C11/C17 with most C23 features and common GNU extensions) and
directly emits native **Mach-O arm64 object files** (no external assembler),
which are linked with the system `ld`.

Usage mirrors gcc/clang:

    bin/pycc -c foo.c -o foo.o
    bin/pycc -o prog main.c foo.o -lm
    bin/pycc -E foo.c

See `docs/standards` for the ISO C drafts used as reference.
