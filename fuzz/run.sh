#!/bin/sh
# Runs every fuzz target for FUZZ_SECONDS each, starting from the committed seeds.
# Usage: sh fuzz/run.sh   (from the repository root, through `mise run fuzz`)
set -eu
: "${KERIS_NIGHTLY:?run through mise, which sets the nightly pin}"
seconds="${FUZZ_SECONDS:-30}"
rustup toolchain install "$KERIS_NIGHTLY" --profile minimal --component rust-src
# Name the host explicitly: cargo-fuzz otherwise builds for the triple it was itself compiled for.
host="$(rustc +"$KERIS_NIGHTLY" -vV | sed -n 's/^host: //p')"
for target in $(cargo +"$KERIS_NIGHTLY" fuzz list); do
  mkdir -p "fuzz/corpus/$target"
  echo "==> fuzzing $target for ${seconds}s"
  # 32 KiB inputs reach past the 12 KiB token limit and the 24 KiB enrollment limit, so both size
  # checks are exercised too.
  cargo +"$KERIS_NIGHTLY" fuzz run --target "$host" "$target" "fuzz/corpus/$target" "fuzz/seeds/$target" -- \
    -max_total_time="$seconds" -max_len=32768 -timeout=10
done
