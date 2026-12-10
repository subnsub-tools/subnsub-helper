//go:build !linux

package main

// zerotierListenerOK is Linux's alone (privroad_zt_linux.go); elsewhere the
// key goes only to the port the service wrote down.
var zerotierListenerOK = func(int) bool { return false }
