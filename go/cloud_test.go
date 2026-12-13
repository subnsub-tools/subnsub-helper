package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// A rule's ref and mark are what functions/_lib/oci.js made of the same rule
// (computed there with ociRef and ociMark), so a ref the card kept from the
// site still names its rule here.
func TestOCIRuleRefsAreTheSitesRefs(t *testing.T) {
	for i, c := range []struct{ rule, ref, mark string }{
		{`{"protocol":"6","source":"0.0.0.0/0","sourceType":"CIDR_BLOCK","isStateless":false,"tcpOptions":{"destinationPortRange":{"min":27958,"max":27958}},"description":"Monitor tunnel"}`, "f2bd39a7be936113bb", "ef440bbcf0e36b2e7a"},
		{`{"protocol":"17","source":"1.2.3.4/32","sourceType":"CIDR_BLOCK","isStateless":false,"udpOptions":{"destinationPortRange":{"max":41641,"min":41641},"sourcePortRange":{"min":1,"max":2}}}`, "ec4a43ef085524cda5", "ec4a43ef085524cda5"},
		{`{"protocol":"1","source":"10.0.0.0/16","isStateless":true,"icmpOptions":{"type":3,"code":4},"description":"a \"quoted\" <note>\n"}`, "46138505a11fe620c4", "a52b53db009b46bd94"},
		{`{"protocol":"all","source":"::/0","sourceType":"CIDR_BLOCK","isStateless":false,"id":"AB12","direction":"INGRESS","timeCreated":"x","description":"ünïcode — 中文"}`, "792232bf456a92ce24", "ed1f4dd194fc9a499f"},
	} {
		var r map[string]any
		dec := json.NewDecoder(strings.NewReader(c.rule))
		dec.UseNumber()
		if err := dec.Decode(&r); err != nil {
			t.Fatal(err)
		}
		if got := ociHash(ociCanon(r, true)); got != c.ref {
			t.Errorf("rule %d: ref %s, the site made %s (%s)", i, got, c.ref, ociCanon(r, true))
		}
		if got := ociHash(ociCanon(r, false)); got != c.mark {
			t.Errorf("rule %d: mark %s, the site made %s", i, got, c.mark)
		}
	}
}

// The approving page hashes q's hash under the version line as it hashes a
// network's list (approve-page.js hashOf): the same 32 bytes, computed there.
func TestTheCloudChallengeIsWhatThePageSigns(t *testing.T) {
	q := `{"id":"c1","p":"oci","op":"power","acct":"abc","ref":"x","action":"start"}`
	if got := hex.EncodeToString(cloudOkChallenge(q)); got != "7039dc626ebbef4b3e4f38e978f6b9f7053aed01c258c5c9bc56f5b43fffda9f" {
		t.Fatalf("the challenge is %s", got)
	}
	if hex.EncodeToString(cloudOkChallenge(q)) == hex.EncodeToString(netOkChallenge(q)) {
		t.Fatal("an approval of a cloud change could be shown as one of the network")
	}
}

type ociTestKey struct {
	priv *rsa.PrivateKey
	f    map[string]string
}

var ociTestKeys = struct {
	sync.Mutex
	list []*rsa.PrivateKey
}{}

// newOCIKey: a key as Oracle Cloud's configuration names it. RSA keys are
// slow to make, so the tests share a few.
func newOCIKey(t *testing.T, n int, region string) ociTestKey {
	t.Helper()
	ociTestKeys.Lock()
	for len(ociTestKeys.list) <= n {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		ociTestKeys.list = append(ociTestKeys.list, k)
	}
	priv := ociTestKeys.list[n]
	ociTestKeys.Unlock()
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	p := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	ten := "ocid1.tenancy.oc1..aaaaaaaa" + strings.Repeat(string(rune('a'+n)), 30)
	return ociTestKey{priv: priv, f: map[string]string{
		"tenancy": ten, "user": "ocid1.user.oc1..aaaaaaaa" + strings.Repeat(string(rune('a'+n)), 30),
		"fingerprint": ociFingerprint(&priv.PublicKey), "region": region, "key": p,
	}}
}

func cloudKeyLine(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestCloudKeysAreKeptAndNeverShown(t *testing.T) {
	passkeyHome(t)
	k := newOCIKey(t, 0, "ap-osaka-1")
	out := runCloudKey(cloudKeyLine(t, map[string]any{"op": "add", "p": "oci", "name": "myserver", "f": k.f})).(map[string]any)
	if out["ok"] != true {
		t.Fatalf("not kept: %v", out)
	}
	id, _ := out["id"].(string)
	if !regexp.MustCompile(`^[0-9a-f]{16}$`).MatchString(id) {
		t.Fatalf("id %q", id)
	}
	text, _ := json.Marshal(cloudKeysView())
	if bytes.Contains(text, []byte("PRIVATE KEY")) || bytes.Contains(text, []byte(`"key"`)) {
		t.Fatalf("the page is told the secret: %s", text)
	}
	if !bytes.Contains(text, []byte(k.f["fingerprint"])) || !bytes.Contains(text, []byte(`"name":"myserver"`)) {
		t.Fatalf("the page is not told the key's names: %s", text)
	}
	if !noPermBits {
		st, err := os.Stat(cloudKeysPath())
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("the file is %v, %v", st, err)
		}
	}
	got, ok := cloudKeyFor("oci", id)
	if !ok || got.F["key"] != strings.TrimSpace(k.f["key"]) {
		t.Fatal("the key kept is not the key given")
	}

	// A key whose fingerprint is another's is not kept.
	bad := map[string]string{}
	for n, v := range k.f {
		bad[n] = v
	}
	bad["fingerprint"] = strings.Repeat("ab:", 15) + "ab"
	if out := runCloudKey(cloudKeyLine(t, map[string]any{"op": "add", "p": "oci", "f": bad})).(map[string]any); out["error"] != "bad-fingerprint" {
		t.Fatalf("a key of another fingerprint: %v", out)
	}
	// Nor one with a passphrase, nor a region that is not one.
	enc := map[string]string{}
	for n, v := range k.f {
		enc[n] = v
	}
	enc["key"] = string(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: []byte{0, 0, 0}}))
	if out := runCloudKey(cloudKeyLine(t, map[string]any{"op": "add", "p": "oci", "f": enc})).(map[string]any); out["error"] != "bad-key-file" {
		t.Fatalf("an encrypted key: %v", out)
	}
	host := map[string]string{}
	for n, v := range k.f {
		host[n] = v
	}
	host["region"] = "evil.example.com/x"
	if out := runCloudKey(cloudKeyLine(t, map[string]any{"op": "add", "p": "oci", "f": host})).(map[string]any); out["error"] != "bad-token-shape" {
		t.Fatalf("a region that names another host: %v", out)
	}

	// The same account again replaces its key; six accounts at most.
	k2 := newOCIKey(t, 1, "ap-osaka-1")
	again := map[string]string{}
	for n, v := range k2.f {
		again[n] = v
	}
	again["tenancy"], again["user"] = k.f["tenancy"], k.f["user"]
	if out := runCloudKey(cloudKeyLine(t, map[string]any{"op": "add", "p": "oci", "f": again})).(map[string]any); out["id"] != id {
		t.Fatalf("the same account under a new key: %v", out)
	}
	if n := len(loadCloudKeys()); n != 1 {
		t.Fatalf("%d keys kept for one account", n)
	}
	for _, r := range []string{"us-sanjose-1", "ap-chuncheon-1", "eu-frankfurt-1", "uk-london-1", "sa-saopaulo-1"} {
		f := map[string]string{}
		for n, v := range k.f {
			f[n] = v
		}
		f["region"] = r
		if out := runCloudKey(cloudKeyLine(t, map[string]any{"op": "add", "p": "oci", "f": f})).(map[string]any); out["ok"] != true {
			t.Fatalf("%s: %v", r, out)
		}
	}
	f := map[string]string{}
	for n, v := range k.f {
		f[n] = v
	}
	f["region"] = "me-dubai-1"
	if out := runCloudKey(cloudKeyLine(t, map[string]any{"op": "add", "p": "oci", "f": f})).(map[string]any); out["error"] != "full" {
		t.Fatalf("a seventh account: %v", out)
	}
	if out := runCloudKey(cloudKeyLine(t, map[string]any{"op": "rm", "id": id})).(map[string]any); out["ok"] != true || len(loadCloudKeys()) != 5 {
		t.Fatalf("not forgotten: %v", out)
	}
	if _, ok := cloudKeyFor("oci", id); ok {
		t.Fatal("a key forgotten is still used")
	}
	if out := runCloudKey(`{"op":"add","p":"oci","f":{},"extra":1}`).(map[string]any); out["error"] != "bad-request" {
		t.Fatalf("a line with more in it: %v", out)
	}
}

// fakeOCI answers as Oracle Cloud's APIs do, and refuses any request whose
// signature its key does not verify.
type fakeOCI struct {
	t     *testing.T
	pub   *rsa.PublicKey
	mu    sync.Mutex
	seen  []string
	rules []any
	etag  string
	put   map[string]any
	ifm   string
	act   string
	// cut: how the security list's GET answers instead ("short": cut off
	// mid-body, "bare": no ingress rules named at all)
	cut string
}

func (f *fakeOCI) verify(r *http.Request, body []byte) bool {
	auth := r.Header.Get("Authorization")
	m := regexp.MustCompile(`headers="([^"]+)",signature="([^"]+)"`).FindStringSubmatch(auth)
	if m == nil {
		return false
	}
	var lines []string
	for _, n := range strings.Fields(m[1]) {
		switch n {
		case "(request-target)":
			lines = append(lines, n+": "+strings.ToLower(r.Method)+" "+r.URL.RequestURI())
		case "host":
			lines = append(lines, "host: "+r.Host)
		case "content-length":
			lines = append(lines, "content-length: "+strconv.Itoa(len(body)))
		default:
			lines = append(lines, n+": "+r.Header.Get(n))
		}
	}
	if r.Method == http.MethodPost || r.Method == http.MethodPut {
		sum := sha256.Sum256(body)
		if r.Header.Get("x-content-sha256") != base64.StdEncoding.EncodeToString(sum[:]) {
			return false
		}
	}
	sig, err := base64.StdEncoding.DecodeString(m[2])
	if err != nil {
		return false
	}
	d := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return rsa.VerifyPKCS1v15(f.pub, crypto.SHA256, d[:], sig) == nil
}

func (f *fakeOCI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.seen = append(f.seen, r.Method+" "+r.Host+" "+r.URL.Path)
	f.mu.Unlock()
	if !f.verify(r, body) {
		w.WriteHeader(401)
		io.WriteString(w, `{"code":"NotAuthenticated"}`)
		return
	}
	j := func(v any) { w.Header().Set("Content-Type", "application/json"); json.NewEncoder(w).Encode(v) }
	ten := "ocid1.tenancy.oc1..aaaaaaaa" + strings.Repeat("a", 30)
	inst := "ocid1.instance.oc1.ap-osaka-1.anvwsljrabcdefghijklmnopqrstuvwxyz"
	p := r.URL.Path
	switch {
	case p == "/20200107/usage":
		var q map[string]any
		json.Unmarshal(body, &q)
		start, _ := q["timeUsageStarted"].(string)
		if q["queryType"] == "COST" {
			j(map[string]any{"items": []any{map[string]any{"skuName": "Outbound Data Transfer", "computedAmount": 0, "currency": "CNY"}}})
			return
		}
		j(map[string]any{"items": []any{map[string]any{"skuName": "Outbound Data Transfer Zone 1", "computedQuantity": 2048.5, "timeUsageStarted": start}}})
	case p == "/20180409/resources":
		j(map[string]any{"items": []any{map[string]any{"compartmentId": ten, "lifecycleState": "RUNNING"}}})
	case p == "/20160918/instances":
		j([]any{map[string]any{"id": inst, "displayName": "myserver", "lifecycleState": "RUNNING", "shape": "VM.Standard.A1.Flex", "availabilityDomain": "Uocm:AP-OSAKA-1-AD-1", "shapeConfig": map[string]any{"ocpus": 4, "memoryInGBs": 24}, "timeCreated": "2025-01-02T03:04:05.000Z"}})
	case strings.HasPrefix(p, "/20160918/tenancies/"):
		j(map[string]any{"name": "home", "homeRegionKey": "KIX"})
	case p == "/20160918/securityLists/ocid1.securitylist.oc1.ap-osaka-1.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":
		if r.Method == http.MethodGet {
			w.Header().Set("ETag", f.etag)
			switch f.cut {
			case "short":
				w.Header().Set("Content-Type", "application/json")
				io.WriteString(w, `{"displayName":"Default","ingressSecurityRules":[{"protocol":"6"`)
			case "bare":
				j(map[string]any{"displayName": "Default"})
			default:
				j(map[string]any{"displayName": "Default", "ingressSecurityRules": f.rules})
			}
			return
		}
		var got map[string]any
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		dec.Decode(&got)
		f.mu.Lock()
		f.put, f.ifm = got, r.Header.Get("if-match")
		f.mu.Unlock()
		j(map[string]any{})
	case p == "/20160918/vnicAttachments":
		j([]any{map[string]any{"vnicId": "ocid1.vnic.oc1.ap-osaka-1.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "lifecycleState": "ATTACHED"}})
	case p == "/20160918/vnics/ocid1.vnic.oc1.ap-osaka-1.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":
		j(map[string]any{"publicIp": "203.0.113.10", "privateIp": "10.0.0.10", "ipv6Addresses": []any{"2001:db8::10"}, "subnetId": "ocid1.subnet.oc1.ap-osaka-1.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"nsgIds": []any{"ocid1.networksecuritygroup.oc1.ap-osaka-1.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}})
	case p == "/20160918/subnets/ocid1.subnet.oc1.ap-osaka-1.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":
		j(map[string]any{"displayName": "public", "securityListIds": []any{"ocid1.securitylist.oc1.ap-osaka-1.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}})
	case p == "/20160918/networkSecurityGroups/ocid1.networksecuritygroup.oc1.ap-osaka-1.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa":
		j(map[string]any{"displayName": "web-nsg"})
	case p == "/20160918/networkSecurityGroups/ocid1.networksecuritygroup.oc1.ap-osaka-1.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/securityRules":
		j([]any{
			map[string]any{"id": "A1B2C3", "direction": "INGRESS", "protocol": "6", "source": "198.51.100.7/32", "sourceType": "CIDR_BLOCK", "isStateless": false, "tcpOptions": map[string]any{"destinationPortRange": map[string]any{"min": 443, "max": 443}}, "description": "from office"},
			map[string]any{"id": "D4E5F6", "direction": "EGRESS", "protocol": "all", "destination": "0.0.0.0/0", "destinationType": "CIDR_BLOCK", "isStateless": false},
		})
	case p == "/20160918/instances/"+inst && r.Method == http.MethodPost:
		f.mu.Lock()
		f.act = r.URL.Query().Get("action")
		f.mu.Unlock()
		j(map[string]any{"lifecycleState": "STARTING"})
	case p == "/redirect":
		http.Redirect(w, r, "https://elsewhere.example/", http.StatusFound)
	default:
		w.WriteHeader(404)
		io.WriteString(w, `{"code":"NotFound"}`)
	}
}

// ociFake keeps a key, points every Oracle Cloud host at a fake, and gives
// back the key's id.
func ociFake(t *testing.T) (*fakeOCI, string) {
	t.Helper()
	passkeyHome(t)
	k := newOCIKey(t, 0, "ap-osaka-1")
	out := runCloudKey(cloudKeyLine(t, map[string]any{"op": "add", "p": "oci", "name": "home", "f": k.f})).(map[string]any)
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatalf("not kept: %v", out)
	}
	f := &fakeOCI{t: t, pub: &k.priv.PublicKey, etag: "e1"}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	was := ociURL
	ociURL = func(host, pq string) string { return srv.URL + pq }
	t.Cleanup(func() { ociURL = was })
	return f, id
}

func TestOCISummaryIsAskedSignedAndAnsweredAsTheSiteDid(t *testing.T) {
	f, id := ociFake(t)
	out := cloudAnswer(context.Background(), cloudQuery{P: "oci", Op: "summary", Acct: id}, time.Now()).(map[string]any)
	if out["ok"] != true {
		t.Fatalf("summary: %v (asked %v)", out, f.seen)
	}
	text, _ := json.Marshal(out)
	var back struct {
		Region    string  `json:"region"`
		GB        float64 `json:"gb"`
		FreeGB    int     `json:"free_gb"`
		Daily     []float64
		Instances []map[string]any
		Tenancy   map[string]string
		Cost      map[string]any
	}
	if err := json.Unmarshal(text, &back); err != nil {
		t.Fatal(err)
	}
	if back.Region != "ap-osaka-1" || back.GB != 2048.5 || back.FreeGB != 10240 || len(back.Instances) != 1 || back.Tenancy["name"] != "home" || back.Cost["currency"] != "CNY" {
		t.Fatalf("summary: %s", text)
	}
	if back.Instances[0]["ref"] != back.Instances[0]["id"] || back.Instances[0]["ad"] != "AP-OSAKA-1-AD-1" || back.Instances[0]["ocpus"] != 4.0 {
		t.Fatalf("instance: %v", back.Instances[0])
	}
	// Every request went to the region's own hosts.
	for _, s := range f.seen {
		host := strings.Fields(s)[1]
		if !strings.HasSuffix(host, ".ap-osaka-1.oraclecloud.com") && !strings.HasSuffix(host, ".ap-osaka-1.oci.oraclecloud.com") {
			t.Fatalf("asked %s", s)
		}
	}
	// A key no longer kept answers nothing.
	if out := cloudAnswer(context.Background(), cloudQuery{P: "oci", Op: "summary", Acct: "0000000000000000"}, time.Now()).(map[string]any); out["error"] != "no-key" {
		t.Fatalf("an unknown key: %v", out)
	}
	// A reading does not carry a command's id, nor is a change one.
	if out := cloudAnswer(context.Background(), cloudQuery{P: "oci", Op: "change", Acct: id}, time.Now()).(map[string]any); out["error"] != "bad-request" {
		t.Fatalf("a change as a reading: %v", out)
	}
}

// The Firewalls card's reading: each instance with its addresses and the
// sets it is under, its subnet's security list and its own NSG, and the
// rules that let in, as the card draws them.
func TestOCIFirewallReadsEachInstancesSets(t *testing.T) {
	f, id := ociFake(t)
	f.rules = []any{map[string]any{"protocol": "6", "source": "0.0.0.0/0", "sourceType": "CIDR_BLOCK", "isStateless": false, "tcpOptions": map[string]any{"destinationPortRange": map[string]any{"min": 22, "max": 22}}}}
	out := cloudAnswer(context.Background(), cloudQuery{P: "oci", Op: "firewall", Acct: id}, time.Now()).(map[string]any)
	if out["ok"] != true {
		t.Fatalf("read: %v", out)
	}
	ms, _ := out["machines"].([]map[string]any)
	sets, _ := out["sets"].([]map[string]any)
	if len(ms) != 1 || len(sets) != 2 {
		t.Fatalf("machines %v sets %v", ms, sets)
	}
	m := ms[0]
	if m["name"] != "myserver" || fmt.Sprint(m["ip4"]) != "[203.0.113.10]" || fmt.Sprint(m["ip6"]) != "[2001:db8::10]" || fmt.Sprint(m["priv"]) != "[10.0.0.10]" || len(m["sets"].([]string)) != 2 {
		t.Fatalf("the instance: %v", m)
	}
	sl, ng := sets[0], sets[1]
	if sl["kind"] != "seclist" || sl["name"] != "Default" || sl["subnet"] != "public" || ng["kind"] != "nsg" || ng["name"] != "web-nsg" {
		t.Fatalf("the sets: %v %v", sl, ng)
	}
	r1, _ := sl["rules"].([]map[string]any)
	r2, _ := ng["rules"].([]map[string]any)
	if len(r1) != 1 || r1[0]["proto"] != "tcp" || r1[0]["src"] != "0.0.0.0/0" || len(r2) != 1 || r2[0]["src"] != "198.51.100.7/32" || r2[0]["note"] != "from office" {
		t.Fatalf("the rules: %v %v", r1, r2)
	}
	if !strings.HasPrefix(fmt.Sprint(r2[0]["ref"]), "id:A1B2C3~") {
		t.Fatalf("an NSG rule is named by its id: %v", r2[0]["ref"])
	}
}

// Every IPv6 address the Firewalls card writes (one host, as the URL
// standard writes it) is a source a rule may let in.
func TestOCITakesEveryIPv6Source(t *testing.T) {
	for _, src := range []string{"::/0", "::1/128", "2001:db8::1/128", "1::2:0:0:3:4/128", "fe80::/128", "0:0:1::/128", "1:2:3:4:5:6:7:0/128"} {
		for _, nsg := range []bool{false, true} {
			if ociRule(json.RawMessage(`{"proto":"all","src":"`+src+`"}`), nsg) == nil {
				t.Errorf("%s (nsg %v): not taken", src, nsg)
			}
		}
	}
	if ociRule(json.RawMessage(`{"proto":"all","src":"2001:db8::1/129"}`), false) != nil {
		t.Error("a prefix past 128 taken")
	}
}

func TestOCIFollowsNoRedirect(t *testing.T) {
	_, id := ociFake(t)
	k, _ := cloudKeyFor("oci", id)
	s := ociSignerOf(k)
	r := s.call(context.Background(), http.MethodGet, "iaas", "/redirect", nil, nil)
	if r.Fail == nil || r.Fail.Error != "refused" {
		t.Fatalf("a redirect: %+v", r)
	}
}

// cloudApprove is the owner's passkey approving q, as the approving page has
// it signed.
func cloudApprove(t *testing.T, p testPasskey, q string, a assertion) *cloudOkAs {
	t.Helper()
	ch := a.challenge
	if ch == nil {
		ch = cloudOkChallenge(q)
	}
	fields := map[string]any{"type": a.typ, "challenge": base64.RawURLEncoding.EncodeToString(ch), "origin": a.origin, "crossOrigin": a.crossOrigin}
	if a.topOrigin != "" {
		fields["topOrigin"] = a.topOrigin
	}
	cd, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	rp := sha256.Sum256([]byte(a.rp))
	ad := append(append([]byte{}, rp[:]...), a.flags, 0, 0, 0, 7)
	cdh := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
	return &cloudOkAs{AD: base64.StdEncoding.EncodeToString(ad), CD: base64.StdEncoding.EncodeToString(cd), Sig: base64.StdEncoding.EncodeToString(p.sign(digest[:]))}
}

func TestACloudChangeThatWidensWaitsForThePasskey(t *testing.T) {
	f, id := ociFake(t)
	pk := newP256Passkey(t, elliptic.P256())
	if err := pinPasskey(pk.line); err != nil {
		t.Fatal(err)
	}
	set := "ocid1.securitylist.oc1.ap-osaka-1.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	old := map[string]any{"protocol": "6", "source": "0.0.0.0/0", "sourceType": "CIDR_BLOCK", "isStateless": false, "tcpOptions": map[string]any{"destinationPortRange": map[string]any{"min": 22, "max": 22}}}
	f.rules = []any{old}
	oldRef := "h:" + ociHash(ociCanon(map[string]any{"protocol": "6", "source": "0.0.0.0/0", "sourceType": "CIDR_BLOCK", "isStateless": false, "tcpOptions": map[string]any{"destinationPortRange": map[string]any{"min": json.Number("22"), "max": json.Number("22")}}}, true))
	qOf := func(cid string, add bool) string {
		ch := map[string]any{"acct": id, "set": set, "kind": "seclist", "remove": []string{oldRef}}
		if add {
			ch["add"] = []any{map[string]any{"proto": "tcp", "from": 22, "to": 22, "src": "203.0.113.7/32", "note": "SSH from home"}}
		}
		return cloudKeyLine(t, map[string]any{"id": cid, "p": "oci", "op": "change", "changes": []any{ch}})
	}
	run := func(cid, q string, ok *cloudOkAs) map[string]any {
		t.Helper()
		line := cloudKeyLine(t, cloudCmd{Q: json.RawMessage(q), Ok: ok})
		return runCloudChange(context.Background(), cid, line, time.Now()).(map[string]any)
	}
	// the result of the one set changed
	one := func(out map[string]any) map[string]any {
		t.Helper()
		rs, _ := out["results"].([]map[string]any)
		if len(rs) != 1 {
			t.Fatalf("results: %v", out)
		}
		return rs[0]
	}
	q := qOf("c1", true)
	if out := run("c1", q, nil); out["error"] != "needs-passkey" {
		t.Fatalf("let in with no passkey: %v", out)
	}
	if f.put != nil {
		t.Fatal("written with no passkey")
	}
	// Approved for another request, or made on another page: refused.
	if out := run("c1", q, cloudApprove(t, pk, qOf("c2", true), goodAssertion())); out["error"] != "passkey-refused" {
		t.Fatalf("another request's approval: %v", out)
	}
	elsewhere := goodAssertion()
	elsewhere.origin = "https://dashboard.subnsub.com"
	if out := run("c1", q, cloudApprove(t, pk, q, elsewhere)); out["error"] != "passkey-refused" {
		t.Fatalf("an approval made on the Dashboard itself: %v", out)
	}
	// Carried by a command of another id: refused whatever it holds.
	if out := run("c9", q, cloudApprove(t, pk, q, goodAssertion())); out["error"] != "bad-request" {
		t.Fatalf("a request under another command: %v", out)
	}
	out := run("c1", q, cloudApprove(t, pk, q, goodAssertion()))
	if r := one(out); out["ok"] != true || r["added"] != 1 || r["removed"] != 1 {
		t.Fatalf("approved: %v", out)
	}
	if f.ifm != "e1" {
		t.Fatalf("written over %q, not the list as read", f.ifm)
	}
	rules, _ := f.put["ingressSecurityRules"].([]any)
	if len(rules) != 1 || ociObj(rules[0])["source"] != "203.0.113.7/32" || ociObj(rules[0])["description"] != "SSH from home" {
		t.Fatalf("written: %v", f.put)
	}
	// Taking a rule away needs no passkey.
	f.put = nil
	f.rules = []any{old}
	if out := run("c3", qOf("c3", false), nil); out["ok"] != true || one(out)["removed"] != 1 || f.put == nil {
		t.Fatalf("taken away: %v", out)
	}
	// A set that refused is not sent the rest of its changes.
	f.put = nil
	f.rules = []any{old}
	two := cloudKeyLine(t, map[string]any{"id": "c4", "p": "oci", "op": "change", "changes": []any{
		map[string]any{"acct": id, "set": set, "kind": "seclist", "remove": []string{"h:" + strings.Repeat("0", 18)}, "add": []any{map[string]any{"proto": "tcp", "from": 80, "to": 80, "src": "198.51.100.0/24"}}},
		map[string]any{"acct": id, "set": set, "kind": "seclist", "remove": []string{oldRef}},
	}})
	out = run("c4", two, cloudApprove(t, pk, two, goodAssertion()))
	rs, _ := out["results"].([]map[string]any)
	if out["ok"] != false || len(rs) != 2 || rs[0]["error"] != "changed" || rs[1]["error"] != "skipped" || f.put != nil {
		t.Fatalf("a set that refused: %v", out)
	}
	// A list read cut short, or one that does not name its rules, is never
	// written over with only what is added.
	for _, cut := range []string{"short", "bare"} {
		f.put, f.cut = nil, cut
		cq := qOf("c6"+cut, true)
		out := run("c6"+cut, cq, cloudApprove(t, pk, cq, goodAssertion()))
		if r := one(out); out["ok"] != false || r["error"] != "unreachable" || f.put != nil {
			t.Fatalf("a list read %s: %v, wrote %v", cut, out, f.put)
		}
	}
	f.cut = ""
	// A key no longer kept stops the whole request.
	gone := cloudKeyLine(t, map[string]any{"id": "c5", "p": "oci", "op": "change", "changes": []any{map[string]any{"acct": "0000000000000000", "set": set, "kind": "seclist", "remove": []string{oldRef}}}})
	if out := run("c5", gone, nil); out["error"] != "no-key" {
		t.Fatalf("a key not kept: %v", out)
	}
	// A passkey a browser's key added from afar approves nothing.
	if err := os.WriteFile(passkeysPath(), []byte(pk.line+" "+passkeyByKeyMark+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if cloudOkBy(q, *cloudApprove(t, pk, q, goodAssertion())) {
		t.Fatal("a passkey added from afar approved a change")
	}
}

func TestAPowerActionWaitsForThePasskey(t *testing.T) {
	f, id := ociFake(t)
	pk := newP256Passkey(t, elliptic.P256())
	if err := pinPasskey(pk.line); err != nil {
		t.Fatal(err)
	}
	inst := "ocid1.instance.oc1.ap-osaka-1.anvwsljrabcdefghijklmnopqrstuvwxyz"
	q := cloudKeyLine(t, map[string]any{"id": "p1", "p": "oci", "op": "power", "acct": id, "ref": inst, "action": "start"})
	if out := runCloudChange(context.Background(), "p1", cloudKeyLine(t, cloudCmd{Q: json.RawMessage(q)}), time.Now()).(map[string]any); out["error"] != "needs-passkey" || f.act != "" {
		t.Fatalf("started with no passkey: %v", out)
	}
	// The line as the page writes it: q as it was hashed, written in.
	line := `{"q":` + q + `,"ok":` + cloudKeyLine(t, cloudApprove(t, pk, q, goodAssertion())) + `}`
	out := runCloudChange(context.Background(), "p1", line, time.Now()).(map[string]any)
	if out["ok"] != true || out["state"] != "STARTING" || f.act != "START" {
		t.Fatalf("started: %v, action %q", out, f.act)
	}
}

func TestCloudCommandsTravelTheTunnelAlone(t *testing.T) {
	for _, k := range []string{"cloud", "cloud-key"} {
		if why := mailboxRefusal(consoleCmd{Kind: k}); why != "tunnel-only" {
			t.Errorf("%s through the relay: %q", k, why)
		}
		if delegatedKind(k) {
			t.Errorf("%s under a delegated key", k)
		}
	}
	if !tailnetInnerOK("/v1/cloud") {
		t.Error("the tailnet road does not serve /v1/cloud")
	}
}
