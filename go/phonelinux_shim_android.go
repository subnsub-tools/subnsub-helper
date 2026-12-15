//go:build android && arm64

package main

import _ "embed"

// linkshim/linkshim.c, built by linkshim/build.sh: what stands in for link(2)
// where Android refuses it (phonelinux.go).
//
//go:embed linkshim/subnsub-link.so
var phoneLinkShim []byte
