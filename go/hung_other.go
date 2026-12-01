//go:build !darwin

package main

// Only macOS keeps a judgment of an app as not answering (hung_darwin.go).
func localHung([]int) []int { return []int{} }
