package main

// Windows hands a child only the handles it is given: nothing to seal
// (fdseal_unix.go).
func sealFDs()               {}
func sealFDsLoop()           {}
func closeInheritedSockets() {}
