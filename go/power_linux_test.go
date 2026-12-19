package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPowerOnMainsReadsTheSupplies(t *testing.T) {
	was := powerSupplyDir
	t.Cleanup(func() { powerSupplyDir = was })
	for _, tc := range []struct {
		name      string
		files     map[string]string
		on, known bool
	}{
		{"a server lists nothing", nil, false, false},
		{"a laptop plugged in", map[string]string{"AC/type": "Mains", "AC/online": "1", "BAT0/type": "Battery", "BAT0/status": "Charging"}, true, true},
		{"a laptop on its battery", map[string]string{"AC/type": "Mains", "AC/online": "0", "BAT0/type": "Battery", "BAT0/status": "Discharging"}, false, true},
		{"a full battery and no adapter listed", map[string]string{"BAT0/type": "Battery", "BAT0/status": "Full"}, true, true},
		{"on USB-C power", map[string]string{"ucsi/type": "USB", "ucsi/online": "1", "BAT0/type": "Battery", "BAT0/status": "Discharging"}, true, true},
		{"a desktop with a wireless mouse", map[string]string{"hidpp/type": "Battery", "hidpp/scope": "Device", "hidpp/status": "Discharging"}, false, false},
	} {
		dir := t.TempDir()
		for name, body := range tc.files {
			p := filepath.Join(dir, filepath.FromSlash(name))
			if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		powerSupplyDir = dir
		if on, known := powerOnMains(); on != tc.on || known != tc.known {
			t.Errorf("%s: on %v known %v, want %v %v", tc.name, on, known, tc.on, tc.known)
		}
	}
	powerSupplyDir = filepath.Join(t.TempDir(), "none")
	if _, known := powerOnMains(); known {
		t.Error("with no such folder it claims to know")
	}
}
