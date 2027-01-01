#!/bin/sh
# Compile TinyCC's big tests/tcctest.c with clang (reference) and pycc; compare outputs.
ROOT=$(cd "$(dirname "$0")/.." && pwd)
B=$ROOT/build; mkdir -p $B/tccinc; touch $B/tccinc/config.h
cd $ROOT/third_party/tinycc/tests || exit 1
FL="-w -std=gnu99 -I$B/tccinc -I../include -I.. -DCC_NAME=CC_clang -Wl,-undefined,dynamic_lookup"
clang -O0 -fno-omit-frame-pointer $FL -o $B/tcctest.clang tcctest.c && $B/tcctest.clang > $B/test.ref 2>&1
$ROOT/bin/pycc $FL -o $B/tcctest.pycc tcctest.c && $B/tcctest.pycc > $B/test.pycc 2>&1
if diff $B/test.ref $B/test.pycc > $B/tcctest.diff; then echo "tcctest: PASS"; else echo "tcctest: FAIL"; head -40 $B/tcctest.diff; fi
