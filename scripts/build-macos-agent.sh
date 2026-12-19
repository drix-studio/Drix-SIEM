#!/bin/sh
# Builds the macOS agent and puts it where the SIEM bundles it into the macOS
# installer offered on the "Add a device" page.
#
#   scripts/build-macos-agent.sh
#
# Run this on a Mac (with Rust) once, then rebuild the SIEM with ./start.sh update.
# macOS binaries cannot be built inside the Linux Docker image the way the Linux and
# Windows agents are, so this one extra step is only needed for the macOS download.
# The binary it writes is committed to the repo, so pushing it and rebuilding on the
# server deploys it; run this again and commit whenever the agent code changes.
set -eu
cd "$(dirname "$0")/.."

[ "$(uname)" = Darwin ] || { echo "Run this on a Mac." >&2; exit 1; }
command -v cargo >/dev/null || { echo "Rust is needed. See https://rustup.rs" >&2; exit 1; }
command -v lipo >/dev/null || { echo "lipo is missing (install the Xcode command-line tools)." >&2; exit 1; }

out=deploy/agents/macos
mkdir -p "$out"

echo "Adding the Apple Silicon and Intel targets (if missing)..."
rustup target add aarch64-apple-darwin x86_64-apple-darwin >/dev/null 2>&1 || true

echo "Building the agent for both processors..."
cargo build --release --locked -p siem-agent --target aarch64-apple-darwin
cargo build --release --locked -p siem-agent --target x86_64-apple-darwin

# One universal binary that runs on every Mac.
lipo -create -output "$out/siem-agent" \
    target/aarch64-apple-darwin/release/siem-agent \
    target/x86_64-apple-darwin/release/siem-agent
chmod 755 "$out/siem-agent"

echo "Wrote $out/siem-agent ($(lipo -archs "$out/siem-agent"))."
echo "Now rebuild the SIEM so it picks it up:  ./start.sh update"
