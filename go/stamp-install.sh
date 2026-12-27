#!/bin/sh
# Stamp the installers for a release, in place:
#
#   sh go/stamp-install.sh DIST INSTALL.SH VERSION INSTALL.PS1
#
# Every SUM_<os>_<arch> line of install.sh takes the SHA-256 DIST/SHA256SUMS
# gives subnsub-helper-<os>-<arch>, and RELEASE the version, which install.sh
# fetches from GitHub first. install.ps1 is the same for Windows: its
# $SUM_windows_<arch> lines take subnsub-windows-<arch>.exe's, and
# $Release the version. A target an installer names and SHA256SUMS does not
# list, or a file SHA256SUMS lists and neither installer names, is an error:
# a machine that would download a binary it cannot verify, or one it is never
# offered.
#
# Run by the release workflow (.github/workflows/release.yml) on the build it
# publishes, and by the maintainers' release script, which checks the two
# agree.
set -eu

dist=$1
installer=$2
version=$3
psinstaller=${4:-}
[ -n "$psinstaller" ] && [ -f "$psinstaller" ] || { echo "no install.ps1 to stamp (fourth argument)" >&2; exit 1; }
case "$version" in
  [0-9][0-9][0-9][0-9].[0-9][0-9].[0-9][0-9].[0-9]*) ;;
  *) echo "not a release version: '$version'" >&2; exit 1 ;;
esac
sums="$dist/SHA256SUMS"
[ -f "$sums" ] || { echo "no $sums" >&2; exit 1; }

tmp=$(mktemp)
pst=$(mktemp)
trap 'rm -f "$tmp" "$tmp.n" "$pst" "$pst.n"' EXIT INT TERM
cp "$installer" "$tmp"
cp "$psinstaller" "$pst"
targets=$(sed -n 's/^SUM_\([a-z0-9_]*\)=.*/\1/p' "$tmp")
[ -n "$targets" ] || { echo "no SUM_ lines in $installer" >&2; exit 1; }
n=0
for t in $targets; do
    name="subnsub-$(echo "$t" | tr '_' '-')"
    s=$(awk -v n="$name" '$2 == n || $2 == "*" n { print $1; exit }' "$sums")
    case "$s" in
      *[!0-9a-f]*|'') echo "$sums lists no $name" >&2; exit 1 ;;
    esac
    [ "${#s}" -eq 64 ] || { echo "$sums: '$s' is not a SHA-256" >&2; exit 1; }
    sed "s|^SUM_$t=.*|SUM_$t=$s|" "$tmp" > "$tmp.n" && mv "$tmp.n" "$tmp"
    printf '  %-16s %s\n' "$t" "$s"
    n=$((n + 1))
done
pstargets=$(sed -n 's/^\$SUM_\(windows_[a-z0-9]*\) = .*$/\1/p' "$pst")
[ -n "$pstargets" ] || { echo "no SUM_windows_ lines in $psinstaller" >&2; exit 1; }
for t in $pstargets; do
    name="subnsub-$(echo "$t" | tr '_' '-').exe"
    s=$(awk -v n="$name" '$2 == n || $2 == "*" n { print $1; exit }' "$sums")
    case "$s" in
      *[!0-9a-f]*|'') echo "$sums lists no $name" >&2; exit 1 ;;
    esac
    [ "${#s}" -eq 64 ] || { echo "$sums: '$s' is not a SHA-256" >&2; exit 1; }
    awk -v t="$t" -v s="$s" 'index($0, "$SUM_" t " = ") == 1 { print "$SUM_" t " = \047" s "\047"; next } { print }' "$pst" > "$pst.n" && mv "$pst.n" "$pst"
    grep -qxF "\$SUM_$t = '$s'" "$pst" || { echo "could not stamp $t in $psinstaller" >&2; exit 1; }
    printf '  %-16s %s\n' "$t" "$s"
    n=$((n + 1))
done
# The helper's binaries; subnsub-telegram is fetched by a helper, never by an
# installer (telegram.go).
# Each binary once: not subnsub-telegram, and not the copies under the
# earlier name (prior-names.sh).
listed=$(awk 'NF >= 2 && $2 !~ /^\*?subnsub-(telegram|helper)-/' "$sums" | wc -l | tr -d ' ')
[ "$listed" -eq "$n" ] || { echo "$sums lists $listed files; the installers carry $n checksums" >&2; exit 1; }
awk -v v="$version" 'index($0, "$Release = \047") == 1 { sub(/^\$Release = \047[^\047]*\047/, "$Release = \047" v "\047") } { print }' "$pst" > "$pst.n" && mv "$pst.n" "$pst"
grep -qF "\$Release = '$version' " "$pst" || { echo "$psinstaller has no Release line to stamp" >&2; exit 1; }
sed "s|^RELEASE=[^ ]*|RELEASE=$version|" "$tmp" > "$tmp.n" && mv "$tmp.n" "$tmp"
grep -q "^RELEASE=$version " "$tmp" || { echo "$installer has no RELEASE line to stamp" >&2; exit 1; }
cat "$tmp" > "$installer"
cat "$pst" > "$psinstaller"
echo "stamped $installer and $psinstaller for $version"
