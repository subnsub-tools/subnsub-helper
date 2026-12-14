//go:build !darwin && !freebsd && (!linux || android)

package main

// Windows reads the icon out of the program itself (tools/winres), and on
// Android the helper is no app: there is no list with a picture for it.

func startAppIcon()           {}
func runAppIcon([]string) int { return 0 }
func appIconName() string     { return "" }
