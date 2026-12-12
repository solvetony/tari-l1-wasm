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

# Stand up an isolated stock Tari v6.3.0 LocalNet for the vault spend gate.
# Usage:
#   scripts/prepare-workspace.sh /workspaces/mounted/projects/tari
#   scripts/localnet-vault.sh <workspace-dir> [data-dir]
set -euo pipefail

workspace=${1:?Pass the prepare-workspace.sh output directory}
data_dir=${2:-$(mktemp -d "${TMPDIR:-/tmp}/tari-vault-localnet.XXXXXX")}
revision=c0055e8d9666baf89da380e95a93dc9a852e0b38

echo "workspace: $workspace"
echo "data dir:  $data_dir"
mkdir -p "$data_dir/node" "$data_dir/miner"

if ! git -C "$workspace" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  echo "warning: $workspace is not a git checkout; assuming stock $revision contents" >&2
fi

echo "Building stock node/miner (this can take several minutes)..."
cargo build --manifest-path "$workspace/Cargo.toml" \
  -p minotari_node -p minotari_miner --release

node_bin="$workspace/target/release/minotari_node"
miner_bin="$workspace/target/release/minotari_miner"
[[ -x "$node_bin" ]] || { echo "missing $node_bin" >&2; exit 1; }
[[ -x "$miner_bin" ]] || { echo "missing $miner_bin" >&2; exit 1; }

# Single-node LocalNet. gRPC on 127.0.0.1:18142 (override TARI_VAULT_LOCALNET_PORT).
port=${TARI_VAULT_LOCALNET_PORT:-18142}
echo "Starting node on 127.0.0.1:${port} ..."
"$node_bin" --network localnet --base-path "$data_dir/node" --non-interactive \
  -p "base_node.grpc_enabled=true" \
  -p "base_node.mining_enabled=true" \
  -p "base_node.grpc_server_allow_methods=get_blocks,submit_transaction" \
  -p "base_node.grpc_address=/ip4/127.0.0.1/tcp/${port}" \
  -p "base_node.p2p.transport.type=tcp" \
  -p "base_node.p2p.transport.tcp.listener_address=/ip4/127.0.0.1/tcp/$((port + 1))" \
  -p "base_node.p2p.allow_test_addresses=true" \
  -p "base_node.storage.orphan_storage_capacity=10" \
  >"$data_dir/node.log" 2>&1 &
node_pid=$!
echo "node pid $node_pid (log: $data_dir/node.log)"

cleanup() {
  echo "stopping node pid $node_pid"
  kill "$node_pid" 2>/dev/null || true
}
trap cleanup EXIT

# Wait for gRPC
for _ in $(seq 1 60); do
  if (echo >"/dev/tcp/127.0.0.1/${port}") >/dev/null 2>&1; then
    echo "node is up"
    break
  fi
  kill -0 "$node_pid" 2>/dev/null || { tail -30 "$data_dir/node.log" >&2; exit 1; }
  sleep 1
done
(echo >"/dev/tcp/127.0.0.1/${port}") >/dev/null 2>&1 || { tail -30 "$data_dir/node.log" >&2; exit 1; }

export TARI_VAULT_LOCALNET_PORT="$port"
export TARI_VAULT_LOCALNET_MINER="$miner_bin"
export TARI_VAULT_LOCALNET_MINER_DIR="$data_dir/miner"

cargo test --manifest-path "$workspace/Cargo.toml" -p tari_l1_wasm \
  --features vault-localnet-test --test vault_localnet -- --ignored --nocapture
