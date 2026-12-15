package main

import (
	"encoding/json"
	"strings"
	"testing"
)

const probeSample = `{"v":1,"sdk":31,"sims":[{"slot":0,"carrier":"No service — Google Fi","sim_operator":"Google Fi","sim_mccmnc":"310240","sim_country":"us","network_operator":"Google Fi","network_mccmnc":"44010","roaming":false,"data_type":"IWLAN","sim_state":"ready","imei":"350000000000001","number":"+15550000000","imsi":"310240000000001","iccid":"8901240000000000001","embedded":true,"signal":{"level":1,"dbm":-112,"kind":"lte"}}],
"cells":[{"registered":true,"type":"lte","mcc":"440","mnc":"10","tac":4097,"ci":123456789,"pci":301,"arfcn":1850,"bands":[3],"dbm":-101,"rsrq":-12,"snr":4,"level":2},{"registered":false,"type":"lte","tac":4097,"ci":987654321,"pci":12,"dbm":-115}],
"wifi":{"enabled":true,"ssid":"home\u0007net","bssid":"aa:bb:cc:dd:ee:ff","rssi":-45,"link_mbps":866,"mhz":5260,"standard":"11ac"},
"location":{"enabled":true,"last":[{"provider":"gps","lat":35.6812,"lon":139.7671,"acc_m":8,"at":1797307793},{"provider":"network","lat":0,"lon":0,"at":1},{"provider":"gps","lat":35.6812,"lon":139.7671,"acc_m":8,"at":1797307793},{"provider":"gps","lat":1.5,"lon":2.5,"at":5,"mock":true}],"fix":{"provider":"fused","lat":35.68,"lon":139.76,"acc_m":20,"at":1797307800,"fresh":true}},
"serial":"8A2Y0E2U6","errors":{"cells":"none"}}`

func TestParsePhoneProbe(t *testing.T) {
	p, errs, err := parsePhoneProbe([]byte(probeSample))
	if err != nil {
		t.Fatal(err)
	}
	if errs["cells"] != "none" {
		t.Errorf("errors: %v", errs)
	}
	if len(p.SIMs) != 1 || p.SIMs[0].IMEI == "" || p.SIMs[0].SIMMCCMNC != "310240" || p.SIMs[0].Signal == nil || *p.SIMs[0].Signal.DBm != -112 {
		t.Errorf("sims: %+v", p.SIMs)
	}
	if len(p.Cells) != 2 || !p.Cells[0].Registered || *p.Cells[0].CI != 123456789 {
		t.Errorf("cells: %+v", p.Cells)
	}
	if p.WiFi == nil || p.WiFi.SSID != "homenet" || *p.WiFi.RSSI != -45 {
		t.Errorf("wifi: %+v", p.WiFi)
	}
	l := p.Location
	if l == nil || l.Best == nil || l.Best.Provider != "fused" || !l.Best.Fresh || len(l.Last) != 1 {
		t.Errorf("location: %+v", l)
	}
	if p.Serial != "8A2Y0E2U6" {
		t.Errorf("serial %q", p.Serial)
	}
	long := strings.Repeat("x", 300)
	q, _, err := parsePhoneProbe([]byte(`{"sims":[{"slot":0,"carrier":"` + long + `"}]}`))
	if err != nil || len(q.SIMs[0].Carrier) != phoneMaxStr {
		t.Errorf("long carrier kept whole: %d", len(q.SIMs[0].Carrier))
	}
	if _, _, err := parsePhoneProbe([]byte("Exception in thread main")); err == nil {
		t.Error("a line that is not JSON was taken")
	}
}

// What leaves by the relay names no one and places no one.
func TestPhoneForRelayKeepsNothingThatNamesOrPlaces(t *testing.T) {
	p, _, err := parsePhoneProbe([]byte(probeSample))
	if err != nil {
		t.Fatal(err)
	}
	p.State = &PhoneState{Screen: "awake"}
	b, _ := json.Marshal(p.forRelay())
	out := string(b)
	for _, secret := range []string{"350000000000001", "+15550000000", "310240000000001", "8901240000000000001",
		"8A2Y0E2U6", "homenet", "aa:bb:cc", "35.68", "139.76", "123456789", "987654321", "4097", `"pci"`, `"arfcn"`} {
		if strings.Contains(out, secret) {
			t.Errorf("relay copy holds %q: %s", secret, out)
		}
	}
	for _, kept := range []string{"Google Fi", "310240", "44010", "IWLAN", `"rssi":-45`, `"mhz":5260`, `"dbm":-101`, `"screen":"awake"`, `"enabled":true`} {
		if !strings.Contains(out, kept) {
			t.Errorf("relay copy lost %q: %s", kept, out)
		}
	}
	// The reading in hand is left as it was.
	if p.SIMs[0].IMEI == "" || p.WiFi.SSID == "" || p.Location.Best == nil {
		t.Error("forRelay changed the reading it was given")
	}
	if (*Phone)(nil).forRelay() != nil {
		t.Error("nil")
	}
}
