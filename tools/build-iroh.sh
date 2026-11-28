#!/bin/sh
# One-time network dependency setup. Products stay in the ignored build cache.
set -eu
revision=013d896ad64cb7acb712f870c59b678bc05f2f10
archive_sha=907b9ca210c94024b6c5a5239ebb5ff6f6f982d14fdef956b6664f051bfb93e5
repo_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
build_dir=${1:-"$repo_root/.zig-cache/iroh"}
mkdir -p "$build_dir/source"
curl -fsSL "https://codeload.github.com/n0-computer/iroh-c-ffi/tar.gz/$revision" -o "$build_dir/source.tar.gz"
actual_sha=$(shasum -a 256 "$build_dir/source.tar.gz" | cut -d ' ' -f 1)
test "$actual_sha" = "$archive_sha"
tar -xzf "$build_dir/source.tar.gz" -C "$build_dir/source" --strip-components=1
cmp "$repo_root/vendor/iroh/irohnet.h" "$build_dir/source/irohnet.h"
patch -p1 -d "$build_dir/source" < "$repo_root/vendor/iroh/explicit-discovery.patch"
cp "$repo_root/vendor/iroh/zig_vcs_ext.rs" "$build_dir/source/src/zig_vcs_ext.rs"
printf '\ninclude!("zig_vcs_ext.rs");\n' >> "$build_dir/source/src/endpoint.rs"
cargo build --release --locked --manifest-path "$build_dir/source/Cargo.toml"
if [ "$(uname -s)" = "Darwin" ]; then
    install_name_tool -id '@rpath/libiroh_c_ffi.dylib' "$build_dir/source/target/release/libiroh_c_ffi.dylib"
    codesign --force --sign - "$build_dir/source/target/release/libiroh_c_ffi.dylib"
fi
if [ "$build_dir" = "$repo_root/.zig-cache/iroh" ]; then
    printf '\nNetworking is ready. Build with: zig build\n'
else
    printf '\nBuild with: zig build -Diroh-lib-dir=%s/source/target/release\n' "$build_dir"
fi
