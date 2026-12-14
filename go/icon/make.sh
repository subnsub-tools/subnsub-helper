#!/bin/sh
# The pictures of the company's mark that go where a system shows a program's
# icon: into the Windows programs (tools/winres, run by build.sh) and beside
# the Linux desktop's own (appicon_xdg.go). The Mac's is macapp/AppIcon.icon.
# Run again when icon.svg or icon-small.svg changes; needs rsvg-convert.
set -eu
cd "$(dirname "$0")"
for n in 16 20 24 32; do rsvg-convert -w $n -h $n icon-small.svg -o $n.png; done
for n in 40 48 64 256; do rsvg-convert -w $n -h $n icon.svg -o $n.png; done
