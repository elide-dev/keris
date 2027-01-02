#!/usr/bin/env bash
# Build and smoke-test one GitHub Release archive from this checkout.
set -euo pipefail

platform=${1:?platform required}
output=${2:?output directory required}
version=$(cargo metadata --locked --no-deps --format-version 1 | jq -er '.packages[] | select(.name == "keris_cli") | .version')
if [[ -n ${3:-} && $3 != "v$version" ]]; then
  echo "Release tag $3 does not match Cargo version $version" >&2
  exit 1
fi
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
payload="$stage/keris-$version-$platform"
mkdir -p "$payload" "$output"
cp LICENSE "$payload/"
case "$platform" in
  linux-amd64|linux-arm64|macos-arm64)
    case "$platform" in
      linux-amd64) target=x86_64-unknown-linux-gnu ;;
      linux-arm64) target=aarch64-unknown-linux-gnu ;;
      macos-arm64) target=aarch64-apple-darwin ;;
    esac
    host=$(rustc -vV | sed -n 's/^host: //p')
    [[ $host == "$target" ]] || { echo "Expected native runner $target, got $host" >&2; exit 1; }
    cargo build --release --locked -p keris_cli --bins --no-default-features \
      --target "$target" --message-format=json-render-diagnostics > "$stage/build.jsonl"
    # Ship every binary keris_cli declares, so a new command cannot be left out of a release.
    bins=$(cargo metadata --locked --no-deps --format-version 1 |
      jq -er '[.packages[] | select(.name == "keris_cli") | .targets[] | select(.kind | index("bin")) | .name] | sort | .[]')
    for bin in $bins; do
      binary=$(jq -s -er --arg bin "$bin" '[.[] | select(.reason == "compiler-artifact" and .target.name == $bin) | .executable | strings] | last' "$stage/build.jsonl")
      cp "$binary" "$payload/$bin"
    done
    [[ -x $payload/keris && -x $payload/git-keris ]] || { echo "Expected keris and git-keris among: $bins" >&2; exit 1; }
    "$payload/keris" --version | grep -Fx "keris $version"
    # Exercise Git discovery and delegation without contacting an issuer.
    mkdir "$stage/test-bin"
    cp "$payload/git-keris" "$stage/test-bin/"
    printf '%s\n' '#!/bin/sh' 'test "$#" = 3 && test "$1" = --device && test "$2" = test-user && test "$3" = "$EXPECTED_TENANT"' > "$stage/test-bin/keris-ssh-renew"
    chmod +x "$stage/test-bin/keris-ssh-renew"
    (
      export PATH="$stage/test-bin:$PATH" GIT_CONFIG_GLOBAL="$stage/test.gitconfig"
      git config --global keris.githubUser test-user
      git keris -h | grep -Fx "Usage: git keris renew [--tenant GITHUB_ORG]"
      EXPECTED_TENANT=elide-dev git keris renew
      EXPECTED_TENANT=second-org git keris renew --tenant second-org
    )
    ;;
  wasm32-unknown-unknown|wasm32-wasip1)
    cargo build --release --locked --target "$platform" --lib \
      -p keris_core -p keris_verifier -p keris_minter -p keris_issuer \
      --features keris_verifier/access,keris_verifier/epy,keris_minter/epy,keris_issuer/software-signer \
      --message-format=json-render-diagnostics > "$stage/build.jsonl"
    mkdir "$payload/deps"
    # Use Cargo's resolved artifact list so an earlier build cannot leak unrelated features into this bundle.
    while IFS= read -r lib; do
      case "$lib" in
        */"$platform"/release/libkeris_*.rlib) cp "$lib" "$payload/" ;;
        */"$platform"/release/*.rlib|*.so|*.dylib) cp "$lib" "$payload/deps/" ;;
      esac
    done < <(jq -r 'select(.reason=="compiler-artifact") | .filenames[]' "$stage/build.jsonl")
    rustc -vV > "$payload/rustc-version.txt"
    externs=()
    for crate in keris_core keris_verifier keris_minter keris_issuer; do
      externs+=(--extern "$crate=$payload/lib$crate.rlib")
    done
    rustc --edition 2024 --target "$platform" -L "dependency=$payload" -L "dependency=$payload/deps" "${externs[@]}" \
      -o "$stage/consumer.wasm" tools/release-consumer.rs
    ;;
  wasm-js)
    cargo build --locked --release -p keris_wasm --target wasm32-unknown-unknown \
      --message-format=json-render-diagnostics > "$stage/build.jsonl"
    module=$(jq -s -er '[.[] | select(.reason == "compiler-artifact" and .target.name=="keris_wasm") | .filenames[] | select(endswith(".wasm"))] | last' "$stage/build.jsonl")
    wasm-bindgen --target web --typescript --out-dir "$payload" --out-name keris "$module"
    jq -n --arg version "$version" '{name:"keris-wasm",version:$version,type:"module",exports:"./keris.js",types:"./keris.d.ts",private:true}' > "$payload/package.json"
    node tools/test-release-wasm.mjs "$payload"
    ;;
  *) echo "Unknown release platform: $platform" >&2; exit 2 ;;
esac
tar -czf "$output/keris-$version-$platform.tar.gz" -C "$stage" "keris-$version-$platform"
