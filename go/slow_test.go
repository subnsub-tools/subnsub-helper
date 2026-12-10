package main

import (
	"os"
	"strconv"
	"testing"
	"time"
)

// testSlow stretches a time a test has shortened, for a machine too slow for
// it. Several tests run a measurement with its second cut to a tenth or
// less; an Android emulator without real hardware acceleration takes 50 to
// 100 ms for one round trip over loopback, and nothing fits in such a
// second. HELPER_TEST_SLOW=5 gives each of those times five times over
// (go/smoke-android.py --slow 5). Unset, the times are as written.
func testSlow(d time.Duration) time.Duration {
	n, err := strconv.Atoi(os.Getenv("HELPER_TEST_SLOW"))
	if err != nil || n < 2 || n > 50 {
		return d
	}
	return d * time.Duration(n)
}

func TestSlowStretchesOnlyWhenAsked(t *testing.T) {
	t.Setenv("HELPER_TEST_SLOW", "")
	if testSlow(time.Second) != time.Second {
		t.Fatal("stretched without being asked")
	}
	t.Setenv("HELPER_TEST_SLOW", "5")
	if testSlow(time.Second) != 5*time.Second {
		t.Fatal("not stretched")
	}
	for _, bad := range []string{"0", "1", "-3", "x", "500"} {
		t.Setenv("HELPER_TEST_SLOW", bad)
		if testSlow(time.Second) != time.Second {
			t.Fatalf("HELPER_TEST_SLOW=%s stretched", bad)
		}
	}
}
