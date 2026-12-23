#!/bin/bash
# Release the desktop apps. The files live on releases, never in GitHub Actions' storage.
#   SHIELD_SERVER_URL=https://… scripts/release.sh build desktop-vX.Y.Z     build from the pushed tag, put the apps on its
#                                    release in this repository; that starts .github/workflows/desktop.yml, which signs
#   scripts/release.sh publish desktop-vX.Y.Z    once that run is green: copy them to the public downloads page
set -euo pipefail
PUBLIC=Mseymur/shield-releases
step=${1:-} tag=${2:-}
version=${tag#desktop-v}
[[ $tag == desktop-v* && ( $step == build || $step == publish ) ]] || { sed -n 2,6p "$0"; exit 2; }
cd "$(dirname "$0")/.."
notes=$PWD/RELEASE_NOTES.md
here=$(git remote get-url origin)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

if [[ $step == build ]]; then
  : "${SHIELD_SERVER_URL:?the https address the apps may talk to}"
  # From the tag as pushed, not from this folder: no uncommitted change can end up in a release
  commit=$(git ls-remote origin "refs/tags/$tag" | cut -f1)
  [[ -n $commit ]] || { echo "$tag isn't pushed"; exit 1; }
  git -C "$(git rev-parse --show-toplevel)" archive "$commit" | tar -x -C "$work"
  cd "$work/desktop"
  [[ $(node -p "require('./package.json').version") == "$version" ]] || { echo "desktop/package.json isn't $version"; exit 1; }
  (cd ../frontend && npm ci && npm run build)
  npm ci
  npm test
  npm run audit
  node scripts/prepare.mjs
  npx electron-builder --mac dir --arm64 --x64 --publish never
  npx electron-builder --win nsis --x64 --publish never
  # tar keeps the symlinks and permissions a Mac app needs
  tar -czf Shield-mac-arm64.app.tgz -C dist/mac-arm64 Shield.app
  tar -czf Shield-mac-x64.app.tgz -C dist/mac Shield.app
  gh release create "$tag" Shield-mac-*.app.tgz dist/Shield-windows-setup.exe --verify-tag \
    --repo "$here" --title "Shield desktop $version" --notes-file "$notes"
else
  files=(Shield-mac-arm64.dmg Shield-mac-x64.dmg Shield-windows-setup.exe)
  gh release download "$tag" --repo "$here" --dir "$work"
  cd "$work"
  shasum -a 256 "${files[@]}" > SHA256SUMS.txt  # stops here if one is missing
  gh release create "$tag" "${files[@]}" SHA256SUMS.txt --repo "$PUBLIC" \
    --title "Shield desktop $version" --notes-file "$notes"
fi
