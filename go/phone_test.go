package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"time"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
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
"traffic":{"today":{"since":1797292800,"cell_rx":52428800,"cell_tx":10485760,"cell_bg":20971520,"wifi_rx":524288000,"wifi_tx":41943040,"wifi_bg":83886080,"items":[{"uid":10241,"pkg":"com.traffic.hog","label":"TrafficHog","cell_rx":41943040,"cell_tx":8388608,"cell_bg":18874368,"wifi_rx":104857600}]},"month":{"since":1796169600,"cell_rx":943718400,"cell_tx":104857600,"wifi_rx":8589934592,"wifi_tx":536870912,"items":[{"uid":10241,"pkg":"com.traffic.hog","label":"TrafficHog","cell_rx":734003200}]}},
"power_use":{"on_battery_s":27300,"screen_on_s":6120,"capacity_mah":4000,"computed_mah":642.5,"screen_mah":210.4,"idle_mah":32.1,"items":[{"uid":10241,"pkg":"com.drain.hog","label":"DrainHog","mah":145.2,"bg_mah":123.0,"cpu_mah":62.1,"wake_mah":38.7,"wake_s":1122,"wake_count":142,"top_wake":"*job*/com.drain.hog/.Sync","fg_s":45}]},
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
		"com.sample.app", "com.android.launcher3", "com.traffic.hog", "TrafficHog", "com.drain.hog", "DrainHog", "642.5", "1122",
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
	for i := 0; i < 20; i++ {
		p.Traffic.Today.Items = append(p.Traffic.Today.Items, PhoneAppTraffic{UID: 10300 + i, Pkg: fmt.Sprintf("com.traffic.app%02d", i), Label: "TrafficApp", CellRx: 1000000, WiFiRx: 9000000})
		p.PowerUse.Items = append(p.PowerUse.Items, PhoneAppPower{UID: 10400 + i, Pkg: fmt.Sprintf("com.power.app%02d", i), Label: "PowerApp", MAh: 42.5, WakeS: 600, TopWake: "*job*/sync"})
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
	noPeer := httptest.NewRequest(http.MethodGet, "/v1/phone", nil)
	noPeerRec := httptest.NewRecorder()
	f.h.ServeHTTP(noPeerRec, noPeer)
	if noPeerRec.Code != http.StatusForbidden {
		t.Fatalf("missing peer /v1/phone got %d, want 403", noPeerRec.Code)
	}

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
	// On an Android host (the android workflow runs these tests on an
	// emulator) the helper is a phone and answers from the device: all that
	// is held there is that the allowlist let the owner key through.
	if onAndroid() {
		if rec2.Code == http.StatusForbidden {
			t.Fatalf("allowed peer on a phone got 403: %s", rec2.Body.String())
		}
		return
	}
	// On a non-Android test host phoneFullCurrent() is nil -> 404 not-a-phone.
	if rec2.Code != http.StatusNotFound || !strings.Contains(rec2.Body.String(), "not-a-phone") {
		t.Fatalf("allowed peer on non-phone got %d: %s", rec2.Code, rec2.Body.String())
	}
}

func TestPhoneAddrMatchBoundaries(t *testing.T) {
	if phoneAddrMatch("+14155551234", "+444155551234") {
		t.Fatal("merged distinct international prefixes +1 and +44")
	}
	if phoneAddrMatch("0014155551234", "+444155551234") {
		t.Fatal("merged distinct international prefixes 001 and +44")
	}
	cases := []struct {
		a, b string
		want bool
	}{
		{"+86 139 1088 4520", "13910884520", true},
		{"+852 5120-9480", "51209480", true},
		{"008613800138620", "13800138620", true},
		{"95555", "95555", true},
		{"95555", "195555", false},
		{"10010", "10086", false},
		{"Google", "google", true},
		{"Google", "Google2", false},
		{"", "95555", false},
	}
	for _, tc := range cases {
		if got := phoneAddrMatch(tc.a, tc.b); got != tc.want {
			t.Errorf("phoneAddrMatch(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestPhoneSQLiteSMSAndCallsFallback(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable")
	}
	dir := t.TempDir()
	smsDB := filepath.Join(dir, "mmssms.db")
	callDB := filepath.Join(dir, "calllog.db")
	py := `
import sqlite3, sys
sms_db, call_db = sys.argv[1], sys.argv[2]
long_body = "OTP 482910 " + ("section—" * 110)
c = sqlite3.connect(sms_db)
c.execute("PRAGMA journal_mode=WAL")
c.execute("CREATE TABLE sms (_id INTEGER PRIMARY KEY, thread_id INTEGER, address TEXT, date INTEGER, read INTEGER, type INTEGER, sub_id INTEGER, body TEXT)")
c.execute("INSERT INTO sms VALUES (10, 7, '+8613910884520', 1797301000000, 1, 2, 1, 'Earlier sent')")
c.execute("INSERT INTO sms VALUES (11, 7, '13910884520',    1797302000000, 0, 1, 3, ?)", (long_body,))
c.execute("INSERT INTO sms VALUES (12, 8, '95555',          1797303000000, 0, 1, 1, 'Bank notice')")
c.execute("INSERT INTO sms VALUES (13, 7, '13910884520',    1797302000000, 1, 1, 3, 'Same second newer ID')")
c.commit()
c.close()

k = sqlite3.connect(call_db)
k.execute("CREATE TABLE calls (_id INTEGER PRIMARY KEY, number TEXT, name TEXT, type INTEGER, date INTEGER, duration INTEGER, geocoded_location TEXT, subscription_id TEXT, is_read INTEGER)")
k.execute("INSERT INTO calls VALUES (1, '+8613910884520', 'Lin', 3, 1797301000000, 0, 'Beijing', '1', 1)")
k.execute("INSERT INTO calls VALUES (2, '+8613910884520', 'Lin', 3, 1797305000000, 0, 'Beijing', '1', 0)")
k.execute("INSERT INTO calls VALUES (3, '+85228901140',   'HK',  2, 1797304000000, 93, 'Hong Kong', '3', 1)")
k.commit()
k.close()
`
	if out, err := exec.Command("python3", "-c", py, smsDB, callDB).CombinedOutput(); err != nil {
		t.Fatalf("python3 sqlite3 setup: %v (%s)", err, out)
	}
	longLen := len([]rune("OTP 482910 " + strings.Repeat("section—", 110)))

	// Summary mode caps bodies to 300 runes and counts total + unread.
	box, _, err := phoneReadSQLiteSMS([]string{filepath.Join(dir, "missing.db"), smsDB}, "", 0, 0, 25)
	if err != nil || box == nil {
		t.Fatalf("summary read failed: %v", err)
	}
	if box.Count != 4 || box.Unread != 2 || len(box.Items) != 4 {
		t.Fatalf("unexpected summary counts: %+v", box)
	}
	if box.Items[0].ID != 12 || box.Items[1].ID != 13 || len([]rune(box.Items[2].Body)) != 300 {
		t.Fatalf("summary order or 300-rune cap wrong: id=%d len=%d", box.Items[0].ID, len([]rune(box.Items[1].Body)))
	}

	// Thread mode unites +86 and domestic rows in thread 7, orders same-second rows by ID DESC, and paginates within the same second via beforeID.
	_, th0, err := phoneReadSQLiteSMS([]string{smsDB}, "+86 139 1088 4520", 0, 0, 1)
	if err != nil || th0 == nil || !th0.HasMore || len(th0.Items) != 1 || th0.Items[0].ID != 13 {
		t.Fatalf("thread page 1 (same-second newest) wrong: %+v (err=%v)", th0, err)
	}
	_, th, err := phoneReadSQLiteSMS([]string{smsDB}, "+86 139 1088 4520", th0.Items[0].At, th0.Items[0].ID, 1)
	if err != nil || th == nil || !th.HasMore || len(th.Items) != 1 || th.Items[0].ID != 11 {
		t.Fatalf("thread page 2 (same-second sibling #11) wrong: %+v (err=%v)", th, err)
	}
	if len([]rune(th.Items[0].Body)) != longLen {
		t.Fatalf("thread body truncated: got %d runes, want %d", len([]rune(th.Items[0].Body)), longLen)
	}
	// Pagination past #11 fetches older item #10.
	_, th2, err := phoneReadSQLiteSMS([]string{smsDB}, "13910884520", th.Items[0].At, th.Items[0].ID, 10)
	if err != nil || th2 == nil || th2.HasMore || len(th2.Items) != 1 || th2.Items[0].ID != 10 {
		t.Fatalf("thread page 3 wrong: %+v (err=%v)", th2, err)
	}

	cbox, err := phoneReadSQLiteCalls([]string{callDB}, 25)
	if err != nil || cbox == nil {
		t.Fatalf("calls read failed: %v", err)
	}
	if cbox.Count != 3 || cbox.Missed != 1 || cbox.Items[0].Kind != "missed" || cbox.Items[1].DurationS != 93 {
		t.Fatalf("unexpected call box: %+v", cbox)
	}
}

func TestPhoneSMSViewAndCommandValidation(t *testing.T) {
	if got := mailboxRefusal(consoleCmd{Kind: "phone-sms"}); got != "tunnel-only" {
		t.Fatalf("mailboxRefusal(phone-sms) = %q, want tunnel-only", got)
	}
	if _, why := parsePhoneSMSReq(`{"to":"+86 139\n95555","body":"hi"}`); why != "bad-address" {
		t.Fatalf("newline in address got %q, want bad-address", why)
	}
	if _, why := parsePhoneSMSReq(`{"to":"---","body":"hi"}`); why != "bad-address" {
		t.Fatalf("non-alnum address got %q, want bad-address", why)
	}
	if _, why := parsePhoneSMSReq(`{"to":"95555","body":"   "}`); why != "empty-body" {
		t.Fatalf("blank body got %q, want empty-body", why)
	}
	if _, why := parsePhoneSMSReq(`{"to":"95555","body":"` + strings.Repeat("§", 1001) + `"}`); why != "too-long" {
		t.Fatalf("1001-rune body got %q, want too-long", why)
	}
	req, why := parsePhoneSMSReq(`{"to":"+852 5120 9480","body":"Received\ncheck passed","sub_id":3}`)
	if why != "" || req.To != "+852 5120 9480" || req.SubID != 3 || !strings.Contains(req.Body, "\n") {
		t.Fatalf("valid request failed: why=%q req=%+v", why, req)
	}

	f := newPrimaryFixture(t)
	stranger := key.NewNode().Public()
	r0 := httptest.NewRequest(http.MethodGet, "/v1/phone/sms?address=95555", nil)
	w0 := httptest.NewRecorder()
	f.h.ServeHTTP(w0, r0)
	if w0.Code != http.StatusForbidden {
		t.Fatalf("missing peer /v1/phone/sms got %d, want 403", w0.Code)
	}

	r1 := httptest.NewRequest(http.MethodGet, "/v1/phone/sms?address=95555", nil)
	r1 = r1.WithContext(transport.WithPeer(r1.Context(), stranger))
	w1 := httptest.NewRecorder()
	f.h.ServeHTTP(w1, r1)
	if w1.Code != http.StatusForbidden {
		t.Fatalf("stranger /v1/phone/sms got %d, want 403", w1.Code)
	}

	r2 := httptest.NewRequest(http.MethodGet, "/v1/phone/sms", nil)
	r2 = r2.WithContext(transport.WithPeer(r2.Context(), f.brows))
	w2 := httptest.NewRecorder()
	f.h.ServeHTTP(w2, r2)
	if w2.Code != http.StatusBadRequest {
		t.Fatalf("missing address /v1/phone/sms got %d, want 400", w2.Code)
	}

	r3 := httptest.NewRequest(http.MethodGet, "/v1/phone/sms?address=95555", nil)
	r3 = r3.WithContext(transport.WithPeer(r3.Context(), f.brows))
	w3 := httptest.NewRecorder()
	f.h.ServeHTTP(w3, r3)
	if onAndroid() { // a phone answers from the device, as above
		if w3.Code == http.StatusForbidden {
			t.Fatalf("allowed peer on a phone /v1/phone/sms got 403: %s", w3.Body.String())
		}
		return
	}
	if w3.Code != http.StatusNotFound || !strings.Contains(w3.Body.String(), "not-a-phone") {
		t.Fatalf("allowed peer on non-phone /v1/phone/sms got %d: %s", w3.Code, w3.Body.String())
	}
}

func TestPhoneScreencapFitStoreAndRoutes(t *testing.T) {
	if got := mailboxRefusal(consoleCmd{Kind: "phone-screencap"}); got != "tunnel-only" {
		t.Fatalf("mailboxRefusal(phone-screencap) = %q, want tunnel-only", got)
	}
	for _, route := range []string{"/v1/phone", "/v1/phone/sms", "/v1/phone/screencap"} {
		if !tailnetInnerOK(route) {
			t.Errorf("tailnetInnerOK(%q) = false, want true", route)
		}
	}
	if _, _, _, _, why := phoneFitScreencap([]byte("Error: failed to read surfaceflinger")); why != "screencap-blocked" {
		t.Fatalf("non-PNG got %q, want screencap-blocked", why)
	}

	// 1) Normal PNG under 3 MiB stays lossless PNG at exact native resolution.
	small := image.NewRGBA(image.Rect(0, 0, 360, 780))
	for y := 0; y < 780; y++ {
		for x := 0; x < 360; x++ {
			small.SetRGBA(x, y, color.RGBA{R: uint8(x % 251), G: uint8(y % 251), B: 90, A: 255})
		}
	}
	var smallBuf bytes.Buffer
	if err := png.Encode(&smallBuf, small); err != nil {
		t.Fatal(err)
	}
	data, mime, w, h, why := phoneFitScreencap(smallBuf.Bytes())
	if why != "" || mime != "image/png" || w != 360 || h != 780 || !bytes.Equal(data, smallBuf.Bytes()) {
		t.Fatalf("small PNG fit failed: why=%q mime=%q %dx%d len=%d", why, mime, w, h, len(data))
	}

	// 2) High-entropy > 3 MiB PNG is automatically transcoded to <= 3 MiB JPEG.
	big := image.NewRGBA(image.Rect(0, 0, 1200, 1400))
	var seed uint32 = 0x9e3779b9
	for i := 0; i < len(big.Pix); i += 4 {
		seed ^= seed << 13
		seed ^= seed >> 17
		seed ^= seed << 5
		big.Pix[i] = byte(seed)
		big.Pix[i+1] = byte(seed >> 8)
		big.Pix[i+2] = byte(seed >> 16)
		big.Pix[i+3] = 255
	}
	var bigBuf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.NoCompression}
	if err := enc.Encode(&bigBuf, big); err != nil {
		t.Fatal(err)
	}
	if bigBuf.Len() <= phoneScreencapMaxBytes {
		t.Fatalf("expected > 3 MiB raw PNG fixture, got %d", bigBuf.Len())
	}
	jData, jMime, jw, jh, jWhy := phoneFitScreencap(bigBuf.Bytes())
	if jWhy != "" || jMime != "image/jpeg" || len(jData) > phoneScreencapMaxBytes || jw != 1200 || jh != 1400 {
		t.Fatalf("oversized PNG fit failed: why=%q mime=%q %dx%d len=%d", jWhy, jMime, jw, jh, len(jData))
	}
	if _, err := jpeg.DecodeConfig(bytes.NewReader(jData)); err != nil {
		t.Fatalf("transcoded JPEG invalid: %v", err)
	}

	// 3) Token-gated /v1/phone/screencap endpoint and TTL expiry.
	tok, err := phoneScreencapStore(data, mime, w, h, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	f := newPrimaryFixture(t)
	stranger := key.NewNode().Public()

	r0 := httptest.NewRequest(http.MethodGet, "/v1/phone/screencap?s="+tok, nil)
	w0 := httptest.NewRecorder()
	f.h.ServeHTTP(w0, r0)
	if w0.Code != http.StatusForbidden {
		t.Fatalf("missing peer /v1/phone/screencap got %d, want 403", w0.Code)
	}

	// A second concurrent capture does not clobber the first token.
	tok2, err := phoneScreencapStore(jData, jMime, jw, jh, time.Now())
	if err != nil || tok2 == tok {
		t.Fatalf("second token store failed: %v", err)
	}

	r1 := httptest.NewRequest(http.MethodGet, "/v1/phone/screencap?s="+tok, nil)
	r1 = r1.WithContext(transport.WithPeer(r1.Context(), stranger))
	w1 := httptest.NewRecorder()
	f.h.ServeHTTP(w1, r1)
	if w1.Code != http.StatusForbidden {
		t.Fatalf("stranger got %d, want 403", w1.Code)
	}

	r2 := httptest.NewRequest(http.MethodGet, "/v1/phone/screencap?s="+strings.Repeat("0", 32), nil)
	r2 = r2.WithContext(transport.WithPeer(r2.Context(), f.brows))
	w2 := httptest.NewRecorder()
	f.h.ServeHTTP(w2, r2)
	if w2.Code != http.StatusNotFound {
		t.Fatalf("wrong token got %d, want 404", w2.Code)
	}

	r3 := httptest.NewRequest(http.MethodGet, "/v1/phone/screencap?s="+tok, nil)
	r3 = r3.WithContext(transport.WithPeer(r3.Context(), f.brows))
	w3 := httptest.NewRecorder()
	f.h.ServeHTTP(w3, r3)
	if w3.Code != http.StatusOK || w3.Header().Get("Content-Type") != "image/png" || !bytes.Equal(w3.Body.Bytes(), data) {
		t.Fatalf("valid token got %d type=%q len=%d", w3.Code, w3.Header().Get("Content-Type"), w3.Body.Len())
	}

	// Expired capture clears held bytes and returns 404.
	tokExp, _ := phoneScreencapStore(data, mime, w, h, time.Now().Add(-3*time.Minute))
	r4 := httptest.NewRequest(http.MethodGet, "/v1/phone/screencap?s="+tokExp, nil)
	r4 = r4.WithContext(transport.WithPeer(r4.Context(), f.brows))
	w4 := httptest.NewRecorder()
	f.h.ServeHTTP(w4, r4)
	if w4.Code != http.StatusNotFound {
		t.Fatalf("expired token got %d, want 404", w4.Code)
	}
	r3b := httptest.NewRequest(http.MethodGet, "/v1/phone/screencap?s="+tok2, nil)
	r3b = r3b.WithContext(transport.WithPeer(r3b.Context(), f.brows))
	w3b := httptest.NewRecorder()
	f.h.ServeHTTP(w3b, r3b)
	if w3b.Code != http.StatusOK || w3b.Header().Get("Content-Type") != "image/jpeg" {
		t.Fatalf("second concurrent token failed: %d", w3b.Code)
	}
	phoneShotHold.Lock()
	_, stillThere := phoneShotHold.entries[tokExp]
	cleared := !stillThere
	phoneShotHold.Unlock()
	if !cleared {
		t.Fatal("expired screencap bytes were not released from memory")
	}
}

func TestPhoneTrafficAndPowerParsedAndCarried(t *testing.T) {
	p, _, err := parsePhoneProbe([]byte(probeSample))
	if err != nil {
		t.Fatal(err)
	}
	if p.Traffic == nil || p.Traffic.Today == nil || p.Traffic.Month == nil || len(p.Traffic.Today.Items) != 1 || p.Traffic.Today.Items[0].Pkg != "com.traffic.hog" {
		t.Fatalf("traffic parsed wrong: %+v", p.Traffic)
	}
	if p.PowerUse == nil || p.PowerUse.ComputedMAh != 642.5 || len(p.PowerUse.Items) != 1 || p.PowerUse.Items[0].WakeS != 1122 {
		t.Fatalf("power_use parsed wrong: %+v", p.PowerUse)
	}
}
