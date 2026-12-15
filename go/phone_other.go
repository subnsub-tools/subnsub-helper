//go:build !linux

package main

// Only Android has a phone to read (phone_linux.go).
func phoneCurrent() *Phone { return nil }

func phoneFullCurrent() *Phone { return nil }

func phoneOnce(int) *Phone { return nil }
