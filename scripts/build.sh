#!/usr/bin/env bash
# Builds dist/chrome and dist/firefox (unpacked) plus store-ready zips.
set -euo pipefail
cd "$(dirname "$0")/.."
rm -rf dist && mkdir -p dist
for target in chrome firefox; do
  out="dist/$target"
  mkdir -p "$out"
  cp -r src/* "$out/"
  cp "manifests/$target.json" "$out/manifest.json"
  # each browser only needs its own background script
  if [ "$target" = chrome ]; then rm "$out/background-firefox.js"; else rm "$out/background-chrome.js"; fi
  (cd "$out" && zip -qr "../cookielock-$target.zip" .)
done
echo "Built dist/chrome, dist/firefox and their zips."
