#!/usr/bin/env bash
#
# mayhem/build.sh — build the deconz-rest-plugin fuzz targets and the known-answer selftest.
#
# The plugin itself is a Qt shared library loaded by the closed-source deCONZ app, so we compile the
# separable parsers directly: cj (cj/cj_all.c), the DDF bundle reader (device_ddf_bundle.cpp), the
# REST JSON parser (json.cpp + utils/scratchmem.cpp) and, from deconz-lib (which upstream's CMake
# FetchContent's at configure time; pre-fetched into the image at a pinned commit), the u_* stream /
# sha256 / arena helpers and the HTTP request header parser (qhttprequest_compat.cpp).
# Everything is rebuilt from scratch on every run (idempotent, offline).
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
: "${DECONZ_LIB:=/opt/toolchains/deps/deconz-lib-e17c72c3/src}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
[ -f "$DECONZ_LIB/deconz/u_bstream.h" ] || { echo "deconz-lib not found at $DECONZ_LIB" >&2; exit 1; }

QT_CFLAGS="$(pkg-config --cflags Qt5Core Qt5Gui)"
QT_LIBS="$(pkg-config --libs Qt5Core Qt5Gui)"
INC=(-I"$SRC" -I"$DECONZ_LIB" -I"$DECONZ_LIB/deconz")
DEFS=()

# compile_lib <outdir> <cflags...>: compile every project/deconz-lib unit the targets need.
# <outdir>/core: cj, DDF bundle, REST JSON, HTTP header (+ u_* helpers); <outdir>/zcl: deconz-lib's
# ZCL frame/attribute decoder with what it links against.
compile_lib() {
  local out="$1"; shift
  local flags=("$@")
  rm -rf "$out"; mkdir -p "$out/core" "$out/zcl"
  local c_core=("$SRC/cj/cj_all.c"
                "$DECONZ_LIB/u_bstream.c" "$DECONZ_LIB/u_sha256.c" "$DECONZ_LIB/u_memory.c"
                "$DECONZ_LIB/u_arena.c" "$DECONZ_LIB/u_sstream.c")
  local cxx_core=("$SRC/device_ddf_bundle.cpp" "$SRC/json.cpp" "$SRC/utils/scratchmem.cpp"
                  "$DECONZ_LIB/qhttprequest_compat.cpp")
  local c_zcl=("$DECONZ_LIB/u_sstream_ex.c")
  local cxx_zcl=("$SRC/mayhem/harnesses/aps_request_id.cpp" "$DECONZ_LIB/zcl.cpp" "$DECONZ_LIB/aps.cpp" "$DECONZ_LIB/dbg_trace.cpp" "$DECONZ_LIB/util.cpp")
  local s
  for s in "${c_core[@]}"; do cc_one "$out/core" "$s" "${flags[@]}" & done
  for s in "${cxx_core[@]}"; do cxx_one "$out/core" "$s" "${flags[@]}" & done
  for s in "${c_zcl[@]}"; do cc_one "$out/zcl" "$s" "${flags[@]}" & done
  for s in "${cxx_zcl[@]}"; do cxx_one "$out/zcl" "$s" "${flags[@]}" & done
  wait_all
}
cc_one()  { local o="$1" s="$2"; shift 2; $CC "$@" "${DEFS[@]}" "${INC[@]}" -c "$s" -o "$o/$(basename "${s%.*}").o"; }
cxx_one() { local o="$1" s="$2"; shift 2; $CXX -std=c++14 -fPIC "$@" "${DEFS[@]}" "${INC[@]}" $QT_CFLAGS -c "$s" -o "$o/$(basename "${s%.*}").o"; }

wait_all() { local rc=0 j; for j in $(jobs -p); do wait "$j" || rc=1; done; return $rc; }

B="$SRC/mayhem/build"
mkdir -p "$B"

# 1) the project units, instrumented (ASan+UBSan, halting) + DWARF 3
FUZZ_FLAGS=($SANITIZER_FLAGS $DEBUG_FLAGS -O1 -fsanitize=fuzzer-no-link)
compile_lib "$B/fuzz" "${FUZZ_FLAGS[@]}"

$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$B/standalone_main.o"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$B/lsan_off.o"

objs() { local d="$1" l; for l in $2; do ls "$d/$l"/*.o; done; }

# 2) the harnesses, each linked twice: libFuzzer binary + run-once standalone reproducer
build_harness() {
  local name="$1" src="$2" lang="$3" libs="${4:-core}"
  local obj="$B/$name.o"
  if [ "$lang" = c ]; then
    $CC "${FUZZ_FLAGS[@]}" "${DEFS[@]}" "${INC[@]}" -c "$src" -o "$obj"
  else
    $CXX -std=c++14 -fPIC "${FUZZ_FLAGS[@]}" "${DEFS[@]}" "${INC[@]}" $QT_CFLAGS -c "$src" -o "$obj"
  fi
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "$obj" $(objs "$B/fuzz" "$libs") "$B/lsan_off.o" $QT_LIBS \
      -o "$SRC/$name"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "$B/standalone_main.o" "$obj" $(objs "$B/fuzz" "$libs") "$B/lsan_off.o" $QT_LIBS \
      -o "$SRC/$name-standalone"
}
build_harness fuzz_cj_parse     "$SRC/mayhem/harnesses/fuzz_cj_parse.c"      c
build_harness fuzz_ddf_bundle   "$SRC/mayhem/harnesses/fuzz_ddf_bundle.cpp"  cxx
build_harness fuzz_json_parse   "$SRC/mayhem/harnesses/fuzz_json_parse.cpp"  cxx
build_harness fuzz_http_header  "$SRC/mayhem/harnesses/fuzz_http_header.cpp" cxx
build_harness fuzz_zcl_frame    "$SRC/mayhem/harnesses/fuzz_zcl_frame.cpp"   cxx "core zcl"

# 3) the known-answer selftest, with normal (unsanitized) flags, for mayhem/test.sh
compile_lib "$B/test" -O2 $COVERAGE_FLAGS
$CXX -std=c++14 -fPIC -O2 $COVERAGE_FLAGS "${DEFS[@]}" "${INC[@]}" $QT_CFLAGS \
    "$SRC/mayhem/selftest.cpp" $(objs "$B/test" "core zcl") $QT_LIBS -o "$B/selftest"

echo "build.sh: done"
