package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"subnsubmonitor/transport"
	"tailscale.com/types/key"
)

const probeSample = `{"v":2,"sdk":35,"probe_uid":2000,
"serial":"SN000001",
"device":{"android_id":"deadbeef12345678","name":"SamplePhone","brand":"vendor","manufacturer":"vendor","model":"ModelOne","oneui":"70000","csc":"AAA","verified_boot":"green","encryption":"encrypted"},
"sims":[{"slot":0,"sub_id":1,"active":true,"carrier":"No service — Google Fi","display_name":"Fi Primary","sim_operator":"Google Fi","sim_mccmnc":"310240","sim_country":"us","network_operator":"Google Fi","network_mccmnc":"44010","roaming":false,"data_type":"IWLAN","sim_state":"ready","imei":"350000000000001","meid":"99000000000001","number":"+15550000000","voicemail":"+15559999999","imsi":"310240000000001","iccid":"8901240000000000001","esim_eid":"89049032000000000000000000000001","embedded":true,"signal":{"level":1,"dbm":-112,"kind":"lte"}}],
"cells":[{"registered":true,"type":"lte","mcc":"440","mnc":"10","tac":4097,"ci":123456789,"pci":301,"arfcn":1850,"bands":[3],"dbm":-101,"rsrq":-12,"snr":4,"level":2},{"registered":false,"type":"lte","tac":4097,"ci":987654321,"pci":12,"dbm":-115}],
"wifi":{"enabled":true,"hotspot":"off","ssid":"home\u0007net","bssid":"aa:bb:cc:dd:ee:ff","mac":"de:ad:be:ef:00:01","ip":"198.51.100.10","gateway":"198.51.100.1","dns":["198.51.100.1"],"rssi":-45,"link_mbps":866,"mhz":5260,"standard":"11ac","security":"wpa2","scan_count":1,"scan":[{"ssid":"neigh-wifi","bssid":"de:ad:be:ef:00:02","rssi":-65,"mhz":5180}],"saved_count":1,"saved":[{"ssid":"saved-cafe","security":"wpa3"}]},
"network":{"active_iface":"wlan0","active_transports":["wifi"],"validated":true,"vpn_active":false,"private_dns_host":"dns.sample.invalid","proxy":"198.51.100.2:8080","links":[{"iface":"wlan0","addrs":["198.51.100.10/24"],"gateway":"198.51.100.1","dns":["198.51.100.1"]}]},
"location":{"enabled":true,"gnss_model":"Broadcom","last":[{"provider":"gps","lat":35.6812,"lon":139.7671,"acc_m":8,"at":1797307793},{"provider":"network","lat":0,"lon":0,"at":1},{"provider":"gps","lat":35.6812,"lon":139.7671,"acc_m":8,"at":1797307793},{"provider":"gps","lat":1.5,"lon":2.5,"at":5,"mock":true}],"fix":{"provider":"fused","lat":35.68,"lon":139.76,"acc_m":20,"at":1797307800,"fresh":true}},
"bluetooth":{"enabled":true,"state":"on","name":"SampleBT","address":"de:ad:be:ef:00:03","bonded_count":1,"connected_count":1,"devices":[{"name":"Earphones","address":"de:ad:be:ef:00:04","connected":true,"battery":85}]},
"audio":{"mode":"normal","ringer":"normal","volumes":{"music":40},"outputs":["bt-a2dp:Earphones"],"media":[{"pkg":"com.player.music","state":"playing","title":"SampleSong","artist":"SampleArtist"}]},
"display":{"width":1080,"height":2340,"fps":120,"max_fps":120,"dpi":480,"locked":false,"next_alarm_pkg":"com.android.deskclock"},
"accounts":{"count":1,"items":[{"type":"com.google","name":"sample@example.invalid"}]},
"notifications":{"zen":"off","count":1,"items":[{"pkg":"com.chat.app","title":"Alice","text":"Meet at 5pm"}]},
"clipboard":{"has":true,"length":13,"text":"clip-sample-9"},
"sms":{"count":1,"unread":1,"items":[{"id":7,"address":"+15551234567","at":1797307000,"kind":"inbox","read":false,"body":"Code 842910"}]},
"calls":{"count":1,"missed":1,"items":[{"number":"+15557654321","name":"Bob Contact","kind":"missed","at":1797306000,"duration_s":0}]},
"contacts":{"count":1,"starred":1,"phones_count":1,"items":[{"name":"Charlie","number":"+15558887777","starred":true}]},
"calendar":{"count":1,"items":[{"title":"Team Sync","location":"Room 402","organizer":"lead@example.invalid","start_at":1797310000}]},
"media_store":{"images":120,"videos":14,"audio":5,"downloads":9},
"apps_detail":{"total":310,"user":82,"foreground_pkg":"com.android.launcher3","items":[{"pkg":"com.sample.app","label":"SampleApp","version":"1.2"}]},
"errors":{"cells":"none","sms.mms":"SecurityException: denied-sample-err"}}`

func TestParsePhoneProbe(t *testing.T) {
	p, errs, err := parsePhoneProbe([]byte(probeSample))
	if err != nil {
		t.Fatal(err)
	}
	if errs["cells"] != "none" || p.Errors["sms.mms"] == "" {
		t.Errorf("errors: %v / %v", errs, p.Errors)
	}
	if len(p.SIMs) != 1 || p.SIMs[0].IMEI == "" || p.SIMs[0].ESIMEID == "" || p.SIMs[0].SIMMCCMNC != "310240" || p.SIMs[0].Signal == nil || *p.SIMs[0].Signal.DBm != -112 {
		t.Errorf("sims: %+v", p.SIMs)
	}
	if len(p.Cells) != 2 || !p.Cells[0].Registered || *p.Cells[0].CI != 123456789 {
		t.Errorf("cells: %+v", p.Cells)
	}
	if p.WiFi == nil || p.WiFi.SSID != "homenet" || *p.WiFi.RSSI != -45 || len(p.WiFi.Scan) != 1 || len(p.WiFi.Saved) != 1 {
		t.Errorf("wifi: %+v", p.WiFi)
	}
	l := p.Location
	if l == nil || l.Best == nil || l.Best.Provider != "fused" || !l.Best.Fresh || len(l.Last) != 1 {
		t.Errorf("location: %+v", l)
	}
	if p.Serial != "SN000001" || p.Device == nil || p.Device.OneUI != "70000" {
		t.Errorf("serial/device: %q %+v", p.Serial, p.Device)
	}
	if p.SMS == nil || len(p.SMS.Items) != 1 || p.Calls == nil || p.Contacts == nil || p.Notifications == nil || p.Clipboard == nil || p.Accounts == nil || p.Bluetooth == nil || p.Network == nil {
		t.Errorf("personal/detail sections missing: %+v", p)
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
	p.State = &PhoneState{Screen: "awake", DefaultIME: "com.sample.ime", NotificationListeners: "com.sample.listener"}
	b, _ := json.Marshal(p.forRelay())
	out := string(b)
	for _, secret := range []string{
		"350000000000001", "99000000000001", "+15550000000", "+15559999999",
		"310240000000001", "8901240000000000001", "89049032000000000000000000000001",
		"Fi Primary", "SN000001", "deadbeef12345678", "SamplePhone",
		"homenet", "aa:bb:cc", "de:ad:be:ef", "198.51.100", "neigh-wifi", "saved-cafe",
		"dns.sample.invalid",
		"35.68", "139.76", "123456789", "987654321", "4097", `"pci"`, `"arfcn"`,
		"SampleBT", "Earphones",
		"SampleSong", "SampleArtist", "com.player.music",
		"sample@example.invalid", "Alice", "Meet at 5pm", "clip-sample-9",
		"+15551234567", "842910", "+15557654321", "Bob Contact",
		"Charlie", "+15558887777", "Team Sync", "Room 402", "lead@example.invalid",
		"com.sample.app", "com.android.launcher3",
		"com.sample.ime", "com.sample.listener", "denied-sample-err", `"errors"`,
	} {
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
	if p.SIMs[0].IMEI == "" || p.WiFi.SSID == "" || p.Location.Best == nil || p.SMS == nil || len(p.Errors) == 0 {
		t.Error("forRelay changed the reading it was given")
	}
	if (*Phone)(nil).forRelay() != nil {
		t.Error("nil")
	}
}

// A phone with hundreds of apps, contacts, scans and messages still fits
// comfortably inside TypeSystem's 64 KiB frame limit while keeping Errors.
func TestPhoneForStreamFitsTypeSystemLimit(t *testing.T) {
	p, _, err := parsePhoneProbe([]byte(probeSample))
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 250; i++ {
		p.AppsDetail.Items = append(p.AppsDetail.Items, PhoneApp{
			Pkg: fmt.Sprintf("com.example.heavy.application.number%03d", i),
			Label: fmt.Sprintf("Heavy Application %03d", i),
			Version: "12.34.567",
			Installer: "com.android.vending",
		})
	}
	for i := 0; i < 150; i++ {
		p.Contacts.Items = append(p.Contacts.Items, PhoneContact{
			Name: fmt.Sprintf("Contact Person %03d", i),
			Number: fmt.Sprintf("+1555000%04d", i),
		})
	}
	for i := 0; i < 30; i++ {
		p.WiFi.Scan = append(p.WiFi.Scan, PhoneWiFiAP{SSID: fmt.Sprintf("AP-%02d", i), BSSID: "aa:bb:cc:dd:ee:ff", RSSI: -50 - i})
		p.Notifications.Items = append(p.Notifications.Items, PhoneNotification{Pkg: "com.app", Title: "Notice", Text: strings.Repeat("w", 280)})
		p.SMS.Items = append(p.SMS.Items, PhoneSMS{Address: "+15550001", Body: strings.Repeat("m", 280)})
	}
	st := p.forStream()
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > phoneStreamMaxLen {
		t.Fatalf("forStream size %d exceeds %d", len(raw), phoneStreamMaxLen)
	}
	if st.Errors["sms.mms"] == "" || st.SMS.Count != 1 || *st.AppsDetail.Total != 310 {
		t.Fatalf("forStream dropped counts or errors: %+v", st)
	}
	f, err := transport.New(transport.TypeSystem, "agent-sample-1", "", &System{Phone: st})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := transport.Encode(f); err != nil {
		t.Fatalf("TypeSystem frame encode failed: %v", err)
	}
}

func TestPhoneViewRequiresAllowlistedPeer(t *testing.T) {
	f := newPrimaryFixture(t)
	stranger := key.NewNode().Public()
	req := httptest.NewRequest(http.MethodGet, "/v1/phone", nil)
	req = req.WithContext(transport.WithPeer(req.Context(), stranger))
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("stranger got %d, want 403", rec.Code)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/v1/phone", nil)
	req2 = req2.WithContext(transport.WithPeer(req2.Context(), f.brows))
	rec2 := httptest.NewRecorder()
	f.h.ServeHTTP(rec2, req2)
	// On a non-Android test host phoneFullCurrent() is nil -> 404 not-a-phone.
	if rec2.Code != http.StatusNotFound || !strings.Contains(rec2.Body.String(), "not-a-phone") {
		t.Fatalf("allowed peer on non-phone got %d: %s", rec2.Code, rec2.Body.String())
	}
}
