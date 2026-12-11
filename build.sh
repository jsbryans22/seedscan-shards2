#!/usr/bin/env bash
# Build the correctness-patched O(1) Profanity offset-table engine (sweep_hash2).
# Ubuntu runners: libsecp256k1-dev from apt; if unavailable, build
# bitcoin-core/secp256k1 locally and link statically.
set -euo pipefail
cd "$(dirname "$0")"
CXX=${CXX:-g++}
FLAGS=${FLAGS:--O3 -march=x86-64-v2 -pthread}

build() { $CXX $FLAGS sweep_hash2.cpp -lsecp256k1 -o sweep_hash2; }

if [ -f /usr/include/secp256k1.h ] || ldconfig -p 2>/dev/null | grep -q libsecp256k1; then
  build && exit 0
fi
if command -v apt-get >/dev/null 2>&1; then
  (sudo apt-get update -qq && sudo apt-get install -y -qq libsecp256k1-dev) && build && exit 0 || true
fi
# source fallback
rm -rf /tmp/secp256k1
git clone --depth 1 --branch v0.4.1 https://github.com/bitcoin-core/secp256k1.git /tmp/secp256k1/src
cmake -S /tmp/secp256k1/src -B /tmp/secp256k1/build -DSECP256K1_ENABLE_MODULE_RECOVERY=ON \
      -DSECP256K1_BUILD_TESTS=OFF -DSECP256K1_BUILD_EXHAUSTIVE_TESTS=OFF \
      -DSECP256K1_BUILD_BENCHMARK=OFF -DSECP256K1_BUILD_CTIME_TESTS=OFF >/dev/null
cmake --build /tmp/secp256k1/build -j"$(nproc)" >/dev/null
$CXX $FLAGS sweep_hash2.cpp -I/tmp/secp256k1/src/include /tmp/secp256k1/build/lib/libsecp256k1.a -o sweep_hash2
