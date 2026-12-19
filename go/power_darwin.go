package main

import (
	"context"
	"strings"
)

// powerOnMains: what pmset says the machine draws from. A Mac with no battery
// says AC Power as well.
func powerOnMains() (on, known bool) {
	out, err := macRun(context.Background(), "/usr/bin/pmset", "-g", "ps")
	if err != nil {
		return false, false
	}
	line, _, _ := strings.Cut(out, "\n")
	switch {
	case strings.Contains(line, "'AC Power'"), strings.Contains(line, "'UPS Power'"):
		return true, true
	case strings.Contains(line, "'Battery Power'"):
		return false, true
	}
	return false, false
}
