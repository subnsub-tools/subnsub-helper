//go:build !linux

package main

// Only Android has a phone to read (phone_linux.go).
func phoneCurrent() *Phone { return nil }

func phoneFullCurrent() *Phone { return nil }

func phoneOnce(int) *Phone { return nil }

// And only a phone is read at a pace (phonepace.go).
func paceViewer() func() { return func() {} }

func runPhonePace(c consoleCmd) consoleResult {
	return consoleResult{ID: c.ID, Kind: "phone-pace", Code: -1, Error: "unsupported"}
}

func phoneThreadSMS(string, int64, int64, int) (*PhoneSMSThread, error) {
	return nil, errNotAPhone
}

func phoneSendSMSExec(int, string, string) (string, string) {
	return "", "unsupported"
}

func phoneScreencapExec() ([]byte, string) {
	return nil, "unsupported"
}
