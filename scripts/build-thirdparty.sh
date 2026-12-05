#!/bin/bash
# Builds the vendored static archives this tree links but does not track.
#
# They are gitignored by the `*.a` rule, so a fresh clone or a new worktree has
# the headers and no archive, and the link fails with `cannot find -lluajit` or
# `cannot find -luring` -- which reads like a missing system package and is not.
#
# `http3` is OpenSSL 3.5, the first with the API a QUIC stack drives TLS 1.3
# through, and ngtcp2 and nghttp3 over it; OpenSSL is linked statically into
# every runtime then, so the binary needs no libssl of the system's. They are
# built here, headers and all, into thirdparty/{openssl,ngtcp2,nghttp3}, which
# git ignores, and need perl and cmake.
#
# `premake` builds premake itself into thirdparty/premake/, only where scripts/premake5, an x86-64 binary, cannot run.
#
# `stemmer` builds Snowball's libstemmer_c, its UTF-8 stemmers alone (29 languages, some 570 KB linked), into
# thirdparty/libstemmer/, for the search library's stemming; without it the library has its own light stemmers only.
#
# `icu` builds ICU's common and i18n libraries statically, with its data cut to collation alone, into thirdparty/icu/,
# for the sql runtime's ICU collations ("de-x-icu", CREATE COLLATION ... provider = icu); without it only "C",
# "POSIX" and the default exist.  It needs python3, which builds the filtered data.
#
#   ./scripts/build-thirdparty.sh [liburing|luajit|http3|premake|stemmer|icu|all]
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WHAT=${1:-all}
LIBURING_TAG=liburing-2.15   # pinned deliberately: see thirdparty/liburing/README
# Pinned as liburing is: a release that changes under the build is a different build. OpenSSL 3.5 is an LTS line.
OPENSSL_TAG=openssl-3.5.9
# Kernel TLS, for a runtime that hands a connection's send key to the kernel; a _TAG, so a change rebuilds OpenSSL.
# CMS and the SIV modes are left out: socketley calls neither, and an advisory about code not built needs no release.
OPENSSL_OPTIONS_TAG="enable-ktls no-cms no-siv"
NGHTTP3_TAG=v1.19.0
NGTCP2_TAG=v1.26.0
# LuaJIT has no releases, only the rolling branch v2.1, so the pin is a commit; an archive names it as 2.1.<commit time>.
LUAJIT_TAG=63c8f1a9b479ba5518cf6a170ff7729178bc3cfd
LUAJIT_RELVER=2.1.1794386141
STEMMER_VER=2.2.0
STEMMER_SHA256=b941d9fe9cf36b4e2f8d3873cd4d8b8775bd94867a1df8d8c001bb8b688377c3
# PostgreSQL 18's images link ICU 78, whose collation an ICU collation here is to match.
ICU_VER=78.1
ICU_SRC_SHA256=6217f58ca39b23127605cfc6c7e0d3475fe4b0d63157011383d716cb41617886
ICU_DATA_SHA256=e7b652244f27194e0ea46a0d21cfc714ee8a818e1fd82d51a93bc91516fdcf65
PREMAKE_REF=v5.0.0-beta8   # scripts/premake5's version; not a _TAG, so a change here rebuilds no library in scripts/update.sh

build_liburing() {
  local tmp; tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' RETURN
  echo "== liburing $LIBURING_TAG"
  git clone --depth 1 --branch "$LIBURING_TAG" https://github.com/axboe/liburing.git "$tmp" >/dev/null 2>&1
  ( cd "$tmp" && ./configure >/dev/null 2>&1 && make -C src -j"$(nproc)" >/dev/null 2>&1 )
  mkdir -p "$ROOT/thirdparty/liburing/liburing"
  cp "$tmp/src/liburing.a"                  "$ROOT/thirdparty/liburing/"
  cp "$tmp/src/include/liburing.h"          "$ROOT/thirdparty/liburing/"
  # Recursive, because liburing.h includes headers from liburing/io_uring/.
  cp -r "$tmp/src/include/liburing"/.       "$ROOT/thirdparty/liburing/liburing/"
  # Checked in the artefact, not in the tag: a clone that silently landed on a
  # different commit would produce a working build of the wrong version.
  local v
  v=$(grep -hoE "IO_URING_VERSION_(MAJOR|MINOR) [0-9]+" \
        "$ROOT/thirdparty/liburing/liburing/io_uring_version.h" | awk '{print $2}' | paste -sd.)
  echo "   archive $(stat -c%s "$ROOT/thirdparty/liburing/liburing.a") bytes, headers report $v"
  [ "$v" = "2.15" ] || { echo "   REFUSED: headers report $v, expected 2.15"; return 2; }
}

# Whether an archive's C half was compiled with optimisation, read off lua_gettop: at -O0 it spills its argument to
# the stack, and such an archive links, passes every test and costs a Lua callback a quarter of its speed.
luajit_optimised() {
  ! objdump -d --no-show-raw-insn "$1" 2>/dev/null \
      | awk '/<lua_gettop>:/ {f = 1; next} f && /ret/ {exit} f' \
      | grep -qE 'mov +%rdi,[^,]*\(%r[sb]p\)|str +x0, *\[(sp|x29)'
}

# Checked in the artefact, as liburing is: an archive of another commit is another LuaJIT, however it got there.
luajit_pinned() { strings -a "$1" 2>/dev/null | grep -qxF "LuaJIT $LUAJIT_RELVER"; }

fetch_luajit() {
  git init -q "$1" && git -C "$1" fetch -q --depth 1 https://github.com/LuaJIT/LuaJIT.git "$LUAJIT_TAG" \
    && git -C "$1" checkout -q FETCH_HEAD
}

# libsocketley.so links LuaJIT too, which takes an archive built position-independent; the daemon keeps the faster one.
build_luajit_pic() {
  echo "== luajit, position-independent"
  local dest="$ROOT/thirdparty/luajit/libluajit_pic.a"
  if [ -f "$dest" ] && luajit_pinned "$dest"; then echo "   $LUAJIT_RELVER already present, left alone"; return 0; fi
  local tmp; tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' RETURN
  fetch_luajit "$tmp" >/dev/null 2>&1 || { echo "   FAILED: could not fetch LuaJIT $LUAJIT_TAG"; return 2; }
  make -C "$tmp/src" -j"$(nproc)" BUILDMODE=static XCFLAGS=-DLUAJIT_ENABLE_GC64 CFLAGS="-O2 -fomit-frame-pointer -fPIC" libluajit.a \
       >/dev/null 2>&1 || { echo "   FAILED: LuaJIT build"; return 2; }
  cp "$tmp/src/libluajit.a" "$dest"
  echo "   built ($(stat -c%s "$dest") bytes)"
  luajit_pinned "$dest" || { echo "   REFUSED: the archive built is not LuaJIT $LUAJIT_RELVER"; rm -f "$dest"; return 2; }
}

build_luajit() {
  echo "== luajit"
  local dest="$ROOT/thirdparty/luajit/libluajit.a"
  if [ -f "$dest" ]; then
    if luajit_optimised "$dest" && luajit_pinned "$dest"; then
      echo "   $LUAJIT_RELVER already present, left alone"
      return 0
    fi
    echo "   present but not an optimised build of $LUAJIT_RELVER, replaced"
    rm -f "$dest"
  fi

  # Always from source: the distribution's libluajit-5.1.a, which this used to copy, is whatever commit it packaged.
  local tmp; tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' RETURN
  fetch_luajit "$tmp" >/dev/null 2>&1 || { echo "   FAILED: could not fetch LuaJIT $LUAJIT_TAG"; return 2; }
  ( cd "$tmp" && make -j"$(nproc)" >/dev/null 2>&1 ) \
    || { echo "   FAILED: LuaJIT build"; return 2; }
  cp "$tmp/src/libluajit.a" "$dest"
  echo "   built from source ($(stat -c%s "$dest") bytes)"
  luajit_pinned "$dest" || { echo "   REFUSED: the archive built is not LuaJIT $LUAJIT_RELVER"; rm -f "$dest"; return 2; }
  luajit_optimised "$dest" || { echo "   REFUSED: the archive built is not optimised"; rm -f "$dest"; return 2; }
}

build_stemmer() {
  echo "== libstemmer_c $STEMMER_VER"
  local dest="$ROOT/thirdparty/libstemmer"
  if [ "$(cat "$dest/.built" 2>/dev/null)" = "$STEMMER_VER" ] && [ -f "$dest/lib/libstemmer.a" ]; then
    echo "   already built, left alone"
    return 0
  fi
  local tmp; tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' RETURN
  curl -sfL --max-time 120 -o "$tmp/s.tgz" "https://snowballstem.org/dist/libstemmer_c-$STEMMER_VER.tar.gz" \
    || { echo "   FAILED: could not fetch libstemmer_c $STEMMER_VER"; return 2; }
  echo "$STEMMER_SHA256  $tmp/s.tgz" | sha256sum -c - >/dev/null 2>&1 \
    || { echo "   REFUSED: the archive is not the libstemmer_c $STEMMER_VER pinned here"; return 2; }
  tar xzf "$tmp/s.tgz" -C "$tmp"
  local src="$tmp/libstemmer_c-$STEMMER_VER"
  mkdir -p "$tmp/o"
  # The UTF-8 stemmers and the table that names them; position-independent, as libsocketley.so links it too.
  for f in "$src"/src_c/stem_UTF_8_*.c "$src"/runtime/*.c "$src"/libstemmer/libstemmer_utf8.c; do
    cc -O2 -fPIC -I"$src/include" -c "$f" -o "$tmp/o/$(basename "$f" .c).o" || { echo "   FAILED: $f"; return 2; }
  done
  rm -rf "$dest" && mkdir -p "$dest/lib" "$dest/include"
  ar rcs "$dest/lib/libstemmer.a" "$tmp"/o/*.o
  cp "$src/include/libstemmer.h" "$dest/include/"
  cp "$src/COPYING" "$dest/COPYING"
  echo "$STEMMER_VER" > "$dest/.built"
  echo "   libstemmer.a $(stat -c%s "$dest/lib/libstemmer.a") bytes"
}

build_icu() {
  echo "== icu $ICU_VER"
  local dest="$ROOT/thirdparty/icu"
  if [ "$(cat "$dest/.built" 2>/dev/null)" = "$ICU_VER" ] && [ -f "$dest/lib/libicudata.a" ]; then
    echo "   already built, left alone"
    return 0
  fi
  local tmp; tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' RETURN
  local url="https://github.com/unicode-org/icu/releases/download/release-$ICU_VER"
  # ICU_ARCHIVES names a directory that holds the two archives already, which the checksums hold to the same pins.
  if [ -n "${ICU_ARCHIVES:-}" ]; then
    cp "$ICU_ARCHIVES/icu4c-$ICU_VER-sources.tgz" "$tmp/src.tgz" && cp "$ICU_ARCHIVES/icu4c-$ICU_VER-data.zip" "$tmp/data.zip" \
      || { echo "   FAILED: no ICU $ICU_VER archives in $ICU_ARCHIVES"; return 2; }
  else
    curl -sfL --max-time 900 -o "$tmp/src.tgz" "$url/icu4c-$ICU_VER-sources.tgz" \
      && curl -sfL --max-time 900 -o "$tmp/data.zip" "$url/icu4c-$ICU_VER-data.zip" \
      || { echo "   FAILED: could not fetch ICU $ICU_VER"; return 2; }
  fi
  printf '%s  %s\n%s  %s\n' "$ICU_SRC_SHA256" "$tmp/src.tgz" "$ICU_DATA_SHA256" "$tmp/data.zip" | sha256sum -c - >/dev/null 2>&1 \
    || { echo "   REFUSED: the archives are not the ICU $ICU_VER pinned here"; return 2; }
  tar xzf "$tmp/src.tgz" -C "$tmp"
  # The data from its sources, so the filter below can cut it: the collation tree, the root's weights, and what
  # opening a collator by a BCP 47 name reads (normalization, likely subtags, keyword types).
  rm -rf "$tmp/icu/source/data"
  python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])' "$tmp/data.zip" "$tmp/icu/source"
  cat > "$tmp/filter.json" <<'JSON'
{
  "strategy": "additive",
  "featureFilters": {
    "coll_tree": "include",
    "coll_ucadata": "include",
    "normalization": "include",
    "misc": "include"
  }
}
JSON
  local jobs; jobs=${JOBS:-$(nproc)}
  ( cd "$tmp/icu/source" && ICU_DATA_FILTER_FILE="$tmp/filter.json" CFLAGS="-O2 -fPIC" CXXFLAGS="-O2 -fPIC" \
      ./configure --prefix="$tmp/out" --enable-static --disable-shared --with-data-packaging=static \
        --disable-tests --disable-samples --disable-extras --disable-icuio --disable-layoutex >/dev/null \
      && make -j"$jobs" >/dev/null 2>&1 && make install >/dev/null 2>&1 ) \
    || { echo "   FAILED: ICU did not build"; return 2; }
  rm -rf "$dest" && mkdir -p "$dest/lib"
  cp -r "$tmp/out/include" "$dest/include"
  cp "$tmp/out/lib/libicui18n.a" "$tmp/out/lib/libicuuc.a" "$tmp/out/lib/libicudata.a" "$dest/lib/"
  cp "$tmp/icu/LICENSE" "$dest/LICENSE"
  echo "$ICU_VER" > "$dest/.built"
  echo "   libicui18n.a + libicuuc.a + libicudata.a $(du -cb "$dest"/lib/*.a | tail -1 | cut -f1) bytes"
}

build_premake() {
  echo "== premake"
  if "$ROOT/scripts/premake5" --version >/dev/null 2>&1; then
    echo "   scripts/premake5 runs here, nothing to build"
    return 0
  fi
  local dest="$ROOT/thirdparty/premake/premake5"
  if "$dest" --version 2>/dev/null | grep -qF "${PREMAKE_REF#v}"; then
    echo "   already built, left alone"
    return 0
  fi
  local tmp; tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' RETURN
  git clone --depth 1 --branch "$PREMAKE_REF" https://github.com/premake/premake-core.git "$tmp" >/dev/null 2>&1 \
    || { echo "   FAILED: could not clone premake"; return 2; }
  # Its bootstrap links libuuid, which is uuid-dev on Debian.
  ( cd "$tmp" && make -f Bootstrap.mak linux >/dev/null 2>&1 ) \
    || { echo "   FAILED: premake build, which needs uuid-dev"; return 2; }
  mkdir -p "$(dirname "$dest")"
  cp "$tmp/bin/release/premake5" "$dest"
  echo "   built $("$dest" --version)"
}

build_http3() {
  # Left alone when the archives of these very tags are there, so a second run costs a few stats.
  local stamp="$OPENSSL_TAG $OPENSSL_OPTIONS_TAG $NGHTTP3_TAG $NGTCP2_TAG"
  if [ "$(cat "$ROOT/thirdparty/ngtcp2/.built" 2>/dev/null)" = "$stamp" ] && \
     [ -f "$ROOT/thirdparty/openssl/lib/libssl.a" ] && [ -f "$ROOT/thirdparty/nghttp3/lib/libnghttp3.a" ] && \
     [ -f "$ROOT/thirdparty/ngtcp2/lib/libngtcp2_crypto_ossl.a" ]; then
    echo "== http3: $stamp already built, left alone"
    return 0
  fi
  local tmp; tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' RETURN
  local jobs; jobs=$(nproc)
  for tool in perl cmake git make; do
    command -v "$tool" >/dev/null 2>&1 || { echo "   FAILED: $tool is needed to build HTTP/3's libraries"; return 2; }
  done

  echo "== openssl $OPENSSL_TAG"
  local ossl="$ROOT/thirdparty/openssl"
  git clone --depth 1 --branch "$OPENSSL_TAG" https://github.com/openssl/openssl.git "$tmp/openssl" >/dev/null 2>&1 \
    || { echo "   FAILED: could not clone OpenSSL"; return 2; }
  rm -rf "$ossl" && mkdir -p "$ossl"
  ( cd "$tmp/openssl" && ./Configure $OPENSSL_OPTIONS_TAG no-shared no-tests no-docs no-apps --prefix="$ossl" --libdir=lib \
        --openssldir=/usr/lib/ssl -fPIC >/dev/null && make -j"$jobs" build_libs >/dev/null 2>&1 && make install_dev >/dev/null 2>&1 ) \
    || { echo "   FAILED: OpenSSL build"; return 2; }
  # The archives only: a headers-and-archive tree, which premake puts before the system's.
  rm -rf "$ossl/lib/pkgconfig" "$ossl/lib/cmake"
  cp "$tmp/openssl/LICENSE.txt" "$ossl/LICENSE.txt"
  echo "   libssl.a $(stat -c%s "$ossl/lib/libssl.a") bytes, libcrypto.a $(stat -c%s "$ossl/lib/libcrypto.a") bytes"

  echo "== nghttp3 $NGHTTP3_TAG"
  local h3="$ROOT/thirdparty/nghttp3"
  git clone --depth 1 --branch "$NGHTTP3_TAG" --recurse-submodules https://github.com/ngtcp2/nghttp3.git "$tmp/nghttp3" >/dev/null 2>&1 \
    || { echo "   FAILED: could not clone nghttp3"; return 2; }
  rm -rf "$h3"
  ( cmake -S "$tmp/nghttp3" -B "$tmp/nghttp3/b" -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$h3" \
        -DCMAKE_INSTALL_LIBDIR=lib -DENABLE_STATIC_LIB=ON -DENABLE_SHARED_LIB=OFF -DENABLE_LIB_ONLY=ON \
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON >/dev/null && cmake --build "$tmp/nghttp3/b" -j"$jobs" >/dev/null && \
    cmake --install "$tmp/nghttp3/b" >/dev/null ) || { echo "   FAILED: nghttp3 build"; return 2; }
  rm -rf "$h3/lib/pkgconfig" "$h3/lib/cmake"
  cp "$tmp/nghttp3/COPYING" "$h3/COPYING"
  echo "   libnghttp3.a $(stat -c%s "$h3/lib/libnghttp3.a") bytes"

  echo "== ngtcp2 $NGTCP2_TAG"
  local tc="$ROOT/thirdparty/ngtcp2"
  git clone --depth 1 --branch "$NGTCP2_TAG" --recurse-submodules https://github.com/ngtcp2/ngtcp2.git "$tmp/ngtcp2" >/dev/null 2>&1 \
    || { echo "   FAILED: could not clone ngtcp2"; return 2; }
  rm -rf "$tc"
  # CMake from 3.31 asks pkg-config what a static OpenSSL needs, and the system's own answers for the system's build.
  ( PKG_CONFIG_LIBDIR="$ossl/lib/pkgconfig" cmake -S "$tmp/ngtcp2" -B "$tmp/ngtcp2/b" -DCMAKE_BUILD_TYPE=Release -DCMAKE_INSTALL_PREFIX="$tc" \
        -DCMAKE_INSTALL_LIBDIR=lib -DENABLE_STATIC_LIB=ON -DENABLE_SHARED_LIB=OFF -DENABLE_LIB_ONLY=ON \
        -DENABLE_OPENSSL=ON -DOPENSSL_ROOT_DIR="$ossl" -DOPENSSL_USE_STATIC_LIBS=ON \
        -DCMAKE_POSITION_INDEPENDENT_CODE=ON >/dev/null 2>&1 && cmake --build "$tmp/ngtcp2/b" -j"$jobs" >/dev/null && \
    cmake --install "$tmp/ngtcp2/b" >/dev/null ) || { echo "   FAILED: ngtcp2 build"; return 2; }
  rm -rf "$tc/lib/pkgconfig" "$tc/lib/cmake"
  cp "$tmp/ngtcp2/COPYING" "$tc/COPYING"
  # Built against the OpenSSL above or not at all: the crypto helper is what drives its QUIC API.
  [ -f "$tc/lib/libngtcp2_crypto_ossl.a" ] || { echo "   REFUSED: ngtcp2 built no OpenSSL crypto helper"; return 2; }
  echo "   libngtcp2.a $(stat -c%s "$tc/lib/libngtcp2.a") bytes, libngtcp2_crypto_ossl.a $(stat -c%s "$tc/lib/libngtcp2_crypto_ossl.a") bytes"
  echo "$stamp" > "$tc/.built"
}

case "$WHAT" in
  liburing) build_liburing ;;
  luajit)   build_luajit && build_luajit_pic ;;
  http3)    build_http3 ;;
  premake)  build_premake ;;
  stemmer)  build_stemmer ;;
  icu)      build_icu ;;
  all)      build_liburing; build_luajit; build_luajit_pic; build_http3; build_premake; build_stemmer; build_icu ;;
  *) echo "usage: $0 [liburing|luajit|http3|premake|stemmer|icu|all]"; exit 1 ;;
esac
