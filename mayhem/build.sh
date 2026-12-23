#!/usr/bin/env bash
#
# mayhem/build.sh — builds the OpenModScan fuzz harness (sanitized, DWARF 3), its standalone
# reproducer, and upstream's own QtTest suite (normal flags) for mayhem/test.sh.
# Qt comes from apt (installed in mayhem/Dockerfile); nothing is fetched here.
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# 1) Upstream's QtTest suite with the project's NORMAL flags (an independent build, not sanitized).
#    The whole project is configured (Qt Widgets etc. come from apt); only the test targets are built.
env -u SANITIZER_FLAGS cmake -S src -B build-tests -G Ninja -DBUILD_TESTING=ON \
    -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS" -DCMAKE_EXE_LINKER_FLAGS="$COVERAGE_FLAGS"
cmake --build build-tests -j"$MAYHEM_JOBS" --target tst_modbustcpclient tst_modbusrtutraffic tst_windowgeometry

# 2) Fuzz harnesses: the code under test compiled with the sanitizers (+ SanCov for the libFuzzer
#    binaries), linked against apt's Qt. Each source is compiled twice: `fz` objects carry coverage
#    instrumentation, `sa` objects (for the run-once -standalone reproducers) do not.
mkdir -p build-fuzz
QT_CFLAGS="$(pkg-config --cflags Qt6Core Qt6Core5Compat Qt6Gui Qt6SerialBus Qt6Network)"
QT_LIBS="$(pkg-config --libs Qt6Core Qt6Core5Compat Qt6Gui Qt6SerialBus Qt6Network)"
CXXFLAGS_FUZZ="-std=c++17 -fPIC -O1 $SANITIZER_FLAGS $DEBUG_FLAGS $QT_CFLAGS -I$SRC/src"

$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -fPIC -c mayhem/lsan_off.cc -o build-fuzz/lsan_off.o
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o build-fuzz/standalone_main.o

for kind in fz sa; do
  cov=""; [ "$kind" = fz ] && cov="-fsanitize=fuzzer-no-link"
  $CXX $CXXFLAGS_FUZZ $cov -c src/modbusmessages/modbusmessage.cpp -o build-fuzz/modbusmessage.$kind.o
  for h in fuzz_modbusmessage fuzz_xml_params; do
    $CXX $CXXFLAGS_FUZZ $cov -c mayhem/$h.cpp -o build-fuzz/$h.$kind.o
  done
done

for h in fuzz_modbusmessage fuzz_xml_params; do
  fz="build-fuzz/$h.fz.o"; sa="build-fuzz/$h.sa.o"
  if [ "$h" = fuzz_modbusmessage ]; then fz="$fz build-fuzz/modbusmessage.fz.o"; sa="$sa build-fuzz/modbusmessage.sa.o"; fi
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE $fz build-fuzz/lsan_off.o $QT_LIBS -o "$SRC/$h"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $sa build-fuzz/lsan_off.o build-fuzz/standalone_main.o $QT_LIBS -o "$SRC/$h-standalone"
done
