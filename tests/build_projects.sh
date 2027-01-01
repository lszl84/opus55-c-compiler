#!/bin/bash
# Build the reference open-source projects with pycc and run their test suites.
# Usage: tests/build_projects.sh [cjson] [zlib] [libpng] [curl] [nginx] [postgres]
# Sources are expected in third_party/ (see tests/fetch_sources.sh).
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PYCC=$ROOT/bin/pycc
B=$ROOT/build
TP=$ROOT/third_party
JOBS=${JOBS:-10}
mkdir -p $B
ALL="cjson zlib libpng curl nginx postgres"
WHAT=${*:-$ALL}
log() { echo "=== $*"; }

build_cjson() {
  rm -rf $B/cjson && mkdir -p $B/cjson && cd $B/cjson || return 1
  CC=$PYCC cmake -G Ninja $TP/cJSON -DENABLE_CJSON_TEST=On -DCMAKE_BUILD_TYPE=Debug > cmake.log 2>&1 &&
  ninja > build.log 2>&1 && ctest 2>&1 | tail -3
}

build_zlib() {
  rm -rf $B/zlib && cp -R $TP/zlib $B/zlib && cd $B/zlib || return 1
  CC=$PYCC ./configure > conf.log 2>&1 && make -j$JOBS > build.log 2>&1 && make test 2>&1 | grep -E "OK|FAIL"
  mkdir -p $B/zlib-static && cp libz.a zlib.h zconf.h $B/zlib-static/
}

build_libpng() {
  rm -rf $B/libpng && mkdir -p $B/libpng && cd $B/libpng || return 1
  CC=$PYCC cmake -G Ninja $TP/libpng -DZLIB_INCLUDE_DIR=$B/zlib-static -DZLIB_LIBRARY=$B/zlib-static/libz.a \
     -DPNG_HARDWARE_OPTIMIZATIONS=OFF -DCMAKE_BUILD_TYPE=Debug > cmake.log 2>&1 &&
  ninja > build.log 2>&1 && ctest -j8 2>&1 | tail -3
}

build_curl() {
  rm -rf $B/curl && mkdir -p $B/curl && cd $B/curl || return 1
  CC=$PYCC cmake -G Ninja $TP/curl -DZLIB_INCLUDE_DIR=$B/zlib-static -DZLIB_LIBRARY=$B/zlib-static/libz.a \
     -DCURL_ENABLE_SSL=OFF -DUSE_LIBIDN2=OFF -DCURL_USE_LIBPSL=OFF -DCURL_USE_LIBSSH2=OFF -DUSE_NGHTTP2=OFF \
     -DCURL_BROTLI=OFF -DCURL_ZSTD=OFF -DBUILD_SHARED_LIBS=OFF -DCMAKE_BUILD_TYPE=Debug > cmake.log 2>&1 &&
  ninja > build.log 2>&1 && ninja tests/testdeps > testdeps.log 2>&1 &&
  (cd tests && perl $TP/curl/tests/runtests.pl -j16 -a -p -r > ../runtests.log 2>&1); grep "TESTDONE\|TESTFAIL" runtests.log
}

build_nginx() {
  HB=/opt/homebrew/opt
  rm -rf $B/nginx && cp -R $TP/nginx $B/nginx && cd $B/nginx || return 1
  auto/configure --with-cc=$PYCC --prefix=$B/nginx/inst \
    --with-cc-opt="-I$B/zlib-static -I$HB/pcre2/include -I$HB/openssl@3/include" \
    --with-ld-opt="-L$B/zlib-static -L$HB/pcre2/lib -L$HB/openssl@3/lib" \
    --with-http_ssl_module --with-http_v2_module --with-http_realip_module --with-http_addition_module \
    --with-http_sub_module --with-http_dav_module --with-http_flv_module --with-http_mp4_module \
    --with-http_gunzip_module --with-http_gzip_static_module --with-http_auth_request_module \
    --with-http_random_index_module --with-http_secure_link_module --with-http_slice_module \
    --with-http_stub_status_module --with-mail --with-mail_ssl_module --with-stream --with-stream_ssl_module \
    --with-stream_realip_module --with-stream_ssl_preread_module --with-threads > conf.log 2>&1 &&
  make -j$JOBS > build.log 2>&1 || return 1
  if [ -d $TP/nginx-tests ]; then
    # *_ssl_conf_command.t hang with this system's perl/TLS stack (with a clang-built nginx too)
    (cd $TP/nginx-tests && TEST_NGINX_BINARY=$B/nginx/objs/nginx prove -j8 $(ls *.t | grep -v ssl_conf_command) > $B/nginx/tests.log 2>&1)
    tail -2 $B/nginx/tests.log
  fi
}

build_postgres() {
  rm -rf $B/pg && mkdir -p $B/pg && cd $B/pg || return 1
  $TP/postgres/configure CC=$PYCC --without-icu --without-readline --with-includes=$B/zlib-static \
     --with-libraries=$B/zlib-static --prefix=$B/pg/inst > conf.log 2>&1 &&
  make -j$JOBS > build.log 2>&1 && make install > install.log 2>&1 &&
  make check > check.log 2>&1; grep -E "tests passed|tests failed" check.log
  make -C src/test/isolation check > iso.log 2>&1; grep -E "tests passed|tests failed" iso.log
  make -C contrib -j$JOBS > contrib.log 2>&1 && make -C contrib install > /dev/null 2>&1 &&
  make -C contrib -k check > contribcheck.log 2>&1; echo "contrib: $(grep -c 'tests passed' contribcheck.log) suites passed, $(grep -c 'tests failed' contribcheck.log) failed"
}

for p in $WHAT; do
  log "$p"
  start=$(date +%s)
  build_$p
  echo "($p took $(( $(date +%s) - start ))s)"
done
