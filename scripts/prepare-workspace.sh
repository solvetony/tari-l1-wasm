#!/usr/bin/env bash
# Copyright 2026 The Tari Project
#
# Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
# following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following
# disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the
# following disclaimer in the documentation and/or other materials provided with the distribution.
#
# 3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote
# products derived from this software without specific prior written permission.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
# INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
# DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
# SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
# SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
# WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
# USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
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
