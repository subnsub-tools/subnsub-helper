#!/bin/sh
# Builds subnsub-link.so from linkshim.c, on an arm64 Linux with gcc. The
# result is committed: the release builds carry no C compiler, and nothing in
# it depends on a system's headers or libraries.
set -eu
cd "$(dirname "$0")"
[ "$(uname -m)" = aarch64 ] || { echo "on an arm64 Linux" >&2; exit 1; }
gcc -shared -fPIC -Os -nostdlib -ffreestanding -fno-stack-protector -fno-asynchronous-unwind-tables \
	-fvisibility=hidden -Wall -Wextra -Wl,--build-id=none,-soname,subnsub-link.so \
	-Wl,-z,max-page-size=16384,-z,noexecstack,--hash-style=both -s -o subnsub-link.so linkshim.c
sha256sum subnsub-link.so
