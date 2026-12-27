#!/bin/sh
# The binaries once more under the name the program had until 2026-12-27
# (subnsub-helper-<os>-<arch>), and SHA256SUMS listing both.
#
#   sh prior-names.sh DIST
#
# A program installed before then asks for itself by that name when it
# updates (it builds the name out of its own runtime.GOOS and runtime.GOARCH,
# and reads the checksum on that name's line), from GitHub's release first and
# from the site after. So every release carries each binary twice, the same
# bytes, for as long as such an install may be out there. Run after the macOS
# binaries are signed: what is copied is what is published.
#
# subnsub-telegram keeps its one name.
set -eu

dist=${1:?usage: prior-names.sh DIST}
cd "$dist"
sha256() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}
n=0
for os in linux darwin freebsd windows android; do
    for f in subnsub-"$os"-*; do
        [ -f "$f" ] || continue
        cp -p "$f" "subnsub-helper-${f#subnsub-}"
        n=$((n + 1))
    done
done
[ "$n" -gt 0 ] || { echo "no subnsub-<os>-<arch> in $dist" >&2; exit 1; }
sha256 subnsub-linux-* subnsub-darwin-* subnsub-freebsd-* subnsub-windows-* subnsub-android-* \
       subnsub-helper-* subnsub-telegram-* > SHA256SUMS
echo "copied $n binaries under their earlier name; rewrote $dist/SHA256SUMS"
