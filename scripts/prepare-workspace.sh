#!/usr/bin/env bash
set -euo pipefail

tari_repo=${1:?Pass the path to a Tari git checkout}
revision=c0055e8d9666baf89da380e95a93dc9a852e0b38
wasm_src=$(cd "$(dirname "$0")/.." && pwd -P)
build_dir=$(mktemp -d)
git -C "$tari_repo" archive "$revision" | tar -x -C "$build_dir"
crate_dir="$build_dir/base_layer/tari_l1_wasm"
mkdir "$crate_dir"
cp -r "$wasm_src"/{Cargo.toml,LICENSE,README.md,src,tests,scripts,smoke_test.mjs} "$crate_dir/"
sed -i '/^members = \[$/a\    "base_layer/tari_l1_wasm",' "$build_dir/Cargo.toml"
printf '\n[target.wasm32-unknown-unknown]\nrustflags = ["--cfg", "getrandom_backend=\\"wasm_js\\""]\n' >> "$build_dir/.cargo/config.toml"
printf '%s\n' "$build_dir"
