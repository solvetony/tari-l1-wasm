# tari-l1-wasm

WebAssembly bindings for Tari L1 (Minotari) core primitives. Build fully-signed Minotari
transactions entirely in the browser — no wallet daemon, no backend.

- **Wallet**: seed-based key derivation, address generation, encrypted backup import/export
- **UTXOs**: recover spendable outputs from scanned chain data (view-key + stealth DH decryption)
- **Transactions**: complete one-sided payments with Bulletproofs+ range proofs, kernel excess
  signatures, sender/script offsets and automatic change — all client-side
- **Submission payloads**: serde JSON for the base node HTTP `/json_rpc` endpoint (plain `fetch`),
  or protobuf `SubmitTransactionRequest` bytes for gRPC/gRPC-Web
- **Primitives**: Ristretto Schnorr sign/verify, Pedersen commitments, BLAKE2b, fee estimation

Published to npm as **[`@chironbuilder/tari-l1-wasm`](https://www.npmjs.com/package/@chironbuilder/tari-l1-wasm)**.

## About this repository

This is the **source** of the `@chironbuilder/tari-l1-wasm` package, opened so others can read it,
file issues and contribute.

> **Heads-up — this crate does not build on its own.** It is a crate of the
> [Tari monorepo](https://github.com/tari-project/tari) (`base_layer/tari_l1_wasm`) and depends on
> `tari_transaction_components` for transaction building and validation, alongside
> `tari_crypto`, `tari_common_types` and `tari_script`, via `workspace = true`.

## Installation (use the package)

```sh
npm install @chironbuilder/tari-l1-wasm
```

## Usage

```js
import {
  WasmWallet,
  WasmTxBuilder,
} from "@chironbuilder/tari-l1-wasm";
// The module self-initializes its WASM instance on import.
// Bundlers (Vite/webpack/rspack) handle the .wasm import automatically.
// Plain Node >= 22 needs: node --experimental-wasm-modules your-script.mjs

// 1. Wallet (or restore with WasmWallet.fromBackupHex(backup, "esmeralda"))
const alice = new WasmWallet("esmeralda");
console.log(alice.getAddress().toBase58());

// 2. Spendable inputs: from scanned chain data via alice.importScannedOutput(...),
//    or self-created handles for testing:
const utxo = alice.createSelfUtxo(5_000_000n); // amounts are BigInt micro-Minotari (uT)

// 3. Build + sign a payment
const builder = new WasmTxBuilder(alice);
builder.addInput(utxo);
builder.addRecipient(recipientAddressBase58OrEmoji, 1_000_000n);
builder.withFeePerGram(2n);
const signed = builder.build();
console.log("fee:", signed.feeMicro, "change:", signed.changeValueMicro);

// 4a. Submit over plain HTTP (base node wallet service)
await fetch(nodeUrl + "/json_rpc", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({
    jsonrpc: "2.0", id: "1", method: "submit_transaction",
    params: { transaction: JSON.parse(signed.toJson()), version: 2 },
  }),
});

// 4b. ...or gRPC: send signed.toSubmitRequestBytes() to BaseNode.SubmitTransaction
```

Recipients must be dual ("one-sided") addresses containing a view key.

## Watch-only scanning

Export a wallet's private view key with `exportPrivateViewKeyHex()`, then create
a watch-only wallet with `WasmWallet.fromViewKeyAndAddress(key, dualAddress)`.
Alternatively, use `fromViewKeyHex(key, publicSpendKey, network)`.

Use `isOutputMine(commitment, encryptedData, senderOffsetPub)` to detect outputs,
or `viewOutput(...)` to recover their value and memo. Free the returned handle.
Watch-only wallets cannot spend.

## Multisig vaults

Fund a 2-of-3 vault with `WasmVaultFundingBuilder`; use two `WasmVaultSigner`
instances and `WasmVaultAssembler` for single-input sweeps or policy rotation.
Amounts and fees are in micro-Minotari. Securely retain member keys and deposit
masks, and free WASM handles after use.

## Building from source

Build in a disposable Tari v6.3.0 workspace. The preparation script registers this crate with Cargo and configures browser randomness without modifying any upstream Rust source or your Tari checkout.

Use `addInput` for mempool submission. `addCompactInput` is for consumers that hydrate inputs from their UTXO set; the signer preserves the chain output hash even when the local output lacks its range proof.

```sh
# From this repository, point at a local Tari clone containing v6.3.0.
# Only the pinned commit is read.
build_dir=$(bash scripts/prepare-workspace.sh ../tari) || exit 1
cd "$build_dir"
wasm-pack build base_layer/tari_l1_wasm --target bundler --release --out-dir pkg
node base_layer/tari_l1_wasm/scripts/prepare-package.mjs --scope @chironbuilder
```

The temporary workspace's `.cargo/config.toml` sets the getrandom `wasm_js`
backend automatically. Native tests (`cargo test -p tari_l1_wasm`) also run from inside the
workspace.

## Contributing

Issues and PRs welcome. Please keep changes to the `tari_l1_wasm` crate here; anything that has to
touch other Tari crates should also go upstream to
[tari-project/tari](https://github.com/tari-project/tari).

## License

BSD-3-Clause — see [LICENSE](./LICENSE). Derived from
[tari-project/tari](https://github.com/tari-project/tari); © The Tari Development Community.
