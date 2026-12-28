#!/usr/bin/env bash
set -euo pipefail
# Public self-contained compiler semantics probe only: no private source, paths,
# error details or test vectors. Rust compiler version matches native bridge.
tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
cat >"$tmp/bad.rs" <<'RS'
fn make<const N: usize>(_: &str) -> [u8; N] { [7; N] }
fn main() {
    let fingerprint = make("synthetic");
    let mut destination = [0u8; 32];
    destination[..].copy_from_slice(&fingerprint);
}
RS
if rustc +1.98.1 --edition=2024 --emit=metadata -o "$tmp/bad.rmeta" "$tmp/bad.rs" >"$tmp/bad.stdout" 2>"$tmp/bad.stderr"; then
  echo "CONST_GENERIC_INFERENCE=UNEXPECTEDLY_CONSTRAINED"
  exit 1
fi
if ! grep -Eq 'E0284|type annotations needed' "$tmp/bad.stderr"; then
  echo "CONST_GENERIC_INFERENCE=WRONG_FAILURE_CLASS"
  exit 1
fi
cat >"$tmp/good.rs" <<'RS'
fn make<const N: usize>(_: &str) -> [u8; N] { [7; N] }
fn main() {
    let fingerprint: [u8; 32] = make("synthetic");
    let mut destination = [0u8; 32];
    destination[..].copy_from_slice(&fingerprint);
}
RS
rustc +1.98.1 --edition=2024 --emit=metadata -o "$tmp/good.rmeta" "$tmp/good.rs" >/dev/null
echo "CONST_GENERIC_INFERENCE=RED_GREEN_CONFIRMED"
