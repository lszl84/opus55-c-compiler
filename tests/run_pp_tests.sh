#!/bin/sh
# Run TinyCC's preprocessor tests (tests/pp) with pycc -E -P
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SRC=$ROOT/third_party/tinycc/tests/pp
pass=0; fail=0
for f in $SRC/*.c $SRC/*.S; do
  b=$(basename $f); n=${b%.*}
  out=$(cd $SRC && $ROOT/bin/pycc -E -P $b 2>&1 | sed "s,$SRC/,,g")
  if [ "$(echo "$out" | sed '/^[[:space:]]*$/d')" = "$(sed '/^[[:space:]]*$/d' $SRC/$n.expect)" ] || \
     diff -b <(echo "$out" | sed '/^[[:space:]]*$/d') <(sed '/^[[:space:]]*$/d' $SRC/$n.expect) >/dev/null 2>&1; then
    pass=$((pass+1))
  else
    fail=$((fail+1)); echo "FAIL $n"
  fi
done
echo "pp: $pass passed, $fail failed"
