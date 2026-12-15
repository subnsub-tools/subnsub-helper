#!/bin/sh
# The pictures of the company's mark that go where a system shows a program's
# icon: into the Windows programs (tools/winres, run by build.sh) and beside
# the Linux desktop's own (appicon_xdg.go). The committed PNGs are scaled from
# macOS's render of macapp/AppIcon.icon (black squircle plate, white S| mark
# shifted 4.5% left) so every platform shares the same rounded shape; this
# script falls back to rsvg-convert on icon.svg when regenerating outside macOS.
set -eu
cd "$(dirname "$0")"
for n in 16 20 24 32 40 48 64 256; do rsvg-convert -w $n -h $n icon.svg -o $n.png; done
