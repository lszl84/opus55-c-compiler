#!/bin/sh
# Fetch the third-party sources used for testing into third_party/
cd "$(dirname "$0")/.." && mkdir -p third_party && cd third_party
for r in TinyCC/tinycc DaveGamble/cJSON madler/zlib pnggroup/libpng curl/curl nginx/nginx nginx/nginx-tests postgres/postgres; do
  d=$(basename $r); [ -d $d ] || git clone -q --depth 1 https://github.com/$r.git
done
[ -d gcc ] || { git clone -q --depth 1 --filter=blob:none --sparse https://github.com/gcc-mirror/gcc.git gcc &&
  (cd gcc && git sparse-checkout set gcc/testsuite/gcc.c-torture/execute); }
