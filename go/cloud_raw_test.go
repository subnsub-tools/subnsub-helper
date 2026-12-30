package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"subnsubmonitor/transport"
)

type rawAsk struct {
	N, H, Of string
	S, Left  int
	Cut      bool
	F        [][]string
}

type rawOut struct {
	OK   bool
	Why  string
	Left int
	Asks []rawAsk
}

// rawRead asks prov with raw, through what the page would be sent.
func rawRead(t *testing.T, prov *cloudProvider, f map[string]string, q cloudQuery) (rawOut, string) {
	t.Helper()
	q.Raw = true
	out := cloudRawOf(context.Background(), prov, cloudKey{P: q.P, ID: "k", F: f}, q, time.Unix(1700000000, 0))
	fr, err := transport.New(transport.TypeCloud, "a", "r", out)
	if err == nil {
		_, err = transport.Encode(fr)
	}
	if err != nil {
		t.Fatalf("not sent: %v", err)
	}
	b, _ := ociJSON(out)
	var o rawOut
	if err := json.Unmarshal(b, &o); err != nil {
		t.Fatal(err)
	}
	return o, string(b)
}

func rawRows(a rawAsk) string {
	l := []string{}
	for _, r := range a.F {
		if len(r) == 1 {
			l = append(l, r[0]+" ?")
		} else {
			l = append(l, r[0]+" "+r[1])
		}
	}
	return strings.Join(l, "\n")
}

// Every field a provider answers with is told by its own name and in its own
// order; what is secret is told by its name alone, wherever it stands.
func TestCloudRawTellsAllButSecrets(t *testing.T) {
	key := strings.Repeat("Sk9", 12)
	withREST(t, func(s restSeen) (int, string, map[string]string) {
		switch s.path {
		case "/v2/one":
			return 200, `{"instance":{"id":"i-1","zeta":3,"alpha":false,"none":null,"empty":"","nothing":[],
				"default_password":"hunter22","kvm":"https://my.example/console?token=abc","tokens_used":7,
				"features":["ipv6","backups"],"nics":[{"ip":"10.0.0.2"},{"ip":"10.0.0.3"}],
				"metadata":{"items":[{"key":"startup-script","value":"rm -rf"},{"key":"team","value":"blue"}],"kind":"compute#metadata","fingerprint":"fp"},
				"other":{"metadata":{"key":"k3y","kind":"k1nd","nested":{"unit":"un1t"}}},"bare":{"metadata":"b4re"},
				"tags":[{"TagKey":"db-password","TagValue":"t4g"},{"TagKey":"team","TagValue":"red"}],
				"headers":[{"HeaderName":"X-Origin","HeaderValue":"h3ad"}],"kube_config":{"clientKeyData":"ckd"},
				"env":[{"name":"DB_PASSWORD","value":"p4ss"},{"name":"REGION","value":"ewr"}],
				"settings":{"enforce":true},"extension":{"typeHandlerVersion":"2.1","settings":{"run":"rm -rf"}},
				"metric":{"metadata":{"unit":"percent"},"aggregatedDatapoints":[{"value":2}]},
				"vm":{"metadata":{"ssh_authorized_keys":"ssh-ed25519 AAAA me","note":"rm -rf"}},
				"echo":"was ` + key + `","log":"https://x.example/a?sig=zz","userData":"I2Ns",
				"text":"two\nlines <b>"},"meta":{"next_page_token":"n1","total":1}}`, nil
		case "/v2/no":
			return 403, `{"error":"no ` + key + `"}`, nil
		case "/oauth/token":
			return 200, `{"access_token":"at","expires_in":5}`, nil
		}
		return 200, `not json`, nil
	})
	seen := []string{}
	prov := &cloudProvider{Public: []string{"tail"}, Read: func(ctx context.Context, k cloudKey, q cloudQuery) any {
		if q.Raw {
			t.Error("the provider is told of raw")
		}
		for _, p := range []string{"/oauth/token", "/v2/one?per_page=2&cursor=c&token=" + key, "/v2/no", "/v2/odd"} {
			r := restDo(ctx, "GET", "https://api.example.com"+p, restBearer(key), nil, "", false)
			seen = append(seen, fmt.Sprint(r.status))
		}
		return cloudFail("no-access")
	}}
	o, b := rawRead(t, prov, map[string]string{"token": key, "tail": "9Sk9"}, cloudQuery{Op: "summary"})
	if strings.Join(seen, " ") != "200 200 403 200" {
		t.Errorf("read: %v", seen)
	}
	for _, s := range []string{key, "hunter22", "rm -rf", "p4ss", "I2Ns", "sig=zz", "abc", "blue", "n1", "\"at\"", "k3y", "k1nd", "un1t", "b4re", "t4g", "h3ad", "ckd"} {
		if strings.Contains(b, s) {
			t.Errorf("%q is told: %s", s, b)
		}
	}
	if !o.OK || o.Why != "no-access" || len(o.Asks) != 4 {
		t.Fatalf("%+v", o)
	}
	if g := rawRows(o.Asks[0]); g != "access_token ?\nexpires_in 5" {
		t.Errorf("a token: %s", g)
	}
	a := o.Asks[1]
	if a.S != 200 || a.Of != "per_page=2" || !strings.HasSuffix(a.N, "/v2/one") || !strings.HasPrefix(a.N, "GET ") {
		t.Errorf("%+v", a)
	}
	want := `instance.id i-1
instance.zeta 3
instance.alpha false
instance.default_password ?
instance.kvm ?
instance.tokens_used 7
instance.features ipv6, backups
instance.nics[0].ip 10.0.0.2
instance.nics[1].ip 10.0.0.3
instance.metadata.items[0].key startup-script
instance.metadata.items[0].value ?
instance.metadata.items[1].key team
instance.metadata.items[1].value ?
instance.metadata.kind compute#metadata
instance.metadata.fingerprint fp
instance.other.metadata.key ?
instance.other.metadata.kind ?
instance.other.metadata.nested.unit ?
instance.bare.metadata ?
instance.tags[0].TagKey db-password
instance.tags[0].TagValue ?
instance.tags[1].TagKey team
instance.tags[1].TagValue red
instance.headers[0].HeaderName X-Origin
instance.headers[0].HeaderValue ?
instance.kube_config ?
instance.env[0].name DB_PASSWORD
instance.env[0].value ?
instance.env[1].name REGION
instance.env[1].value ewr
instance.settings.enforce true
instance.extension.typeHandlerVersion 2.1
instance.extension.settings ?
instance.metric.metadata.unit percent
instance.metric.aggregatedDatapoints[0].value 2
instance.vm.metadata.ssh_authorized_keys ssh-ed25519 AAAA me
instance.vm.metadata.note ?
instance.echo ?
instance.log ?
instance.userData ?
instance.text two lines <b>
meta.total 1`
	if g := rawRows(a); g != want {
		t.Errorf("rows:\n%s", g)
	}
	// a refusal by its status; an answer that cannot be read is said to be so
	if o.Asks[2].S != 403 || len(o.Asks[2].F) != 0 || o.Asks[2].Cut || o.Asks[3].S != 200 || len(o.Asks[3].F) != 0 || !o.Asks[3].Cut || a.Cut {
		t.Errorf("%+v", o.Asks[2:])
	}
}

// Only the hosts that hand out tokens are left out, not a thing called token;
// and what a request asked for is told without where its list goes on from.
func TestCloudRawNamesRequests(t *testing.T) {
	for u, want := range map[string]bool{
		"https://oauth2.googleapis.com/token":                                          true,
		"https://login.microsoftonline.com/t/oauth2/v2.0/token":                        true,
		"https://compute.googleapis.com/compute/v1/projects/p/zones/z/instances/token": false,
	} {
		req, _ := http.NewRequest("GET", u, nil)
		if cloudRawSkips(req) != want {
			t.Errorf("%s", u)
		}
	}
	req, _ := http.NewRequest("POST", "https://lightsail.eu-west-1.amazonaws.com/", strings.NewReader(`{"instanceName":"web","pageToken":"p4ge","NextToken":"n3xt","period":300}`))
	req.Header.Set("x-amz-target", "Lightsail_20161128.GetInstance")
	if n, of := cloudRawName(req); n != "GetInstance" || of != "instanceName=web · period=300" {
		t.Errorf("%s | %s", n, of)
	}
}

// A thing that is gone, whose name another has now, is not told as the other.
func TestCloudRawOfWhatIsGone(t *testing.T) {
	withREST(t, func(restSeen) (int, string, map[string]string) { return 200, `{"id":"2","name":"web"}`, nil })
	prov := &cloudProvider{Read: func(ctx context.Context, k cloudKey, q cloudQuery) any {
		restDo(ctx, "GET", "https://api.example.com/web", nil, nil, "", false)
		return cloudFail("gone")
	}}
	o, b := rawRead(t, prov, nil, cloudQuery{Op: "detail"})
	if o.OK || len(o.Asks) != 0 || !strings.Contains(b, `"gone"`) {
		t.Errorf("%s", b)
	}
}

// What a value takes in the answer is reckoned as Go writes it.
func TestCloudRawCost(t *testing.T) {
	for _, s := range []string{"plain", `a"b\c`, "<&>", "\u2028\u2029\u2026", "é€"} {
		if b, _ := json.Marshal(s); cloudRawCost(s) != len(b)-2 {
			t.Errorf("%q: %d, not %d", s, cloudRawCost(s), len(b)-2)
		}
	}
}

// A reading that never asked anything is refused as it always was.
func TestCloudRawRefusesAsTheReading(t *testing.T) {
	prov := &cloudProvider{Read: func(context.Context, cloudKey, cloudQuery) any { return cloudFail("bad-request") }}
	m, _ := cloudRawOf(context.Background(), prov, cloudKey{}, cloudQuery{}, time.Now()).(map[string]any)
	if m["ok"] != false || m["error"] != "bad-request" {
		t.Errorf("%v", m)
	}
}

// An answer in XML is read the same: EC2's items and S3's repeated elements
// are lists.
func TestCloudRawReadsXML(t *testing.T) {
	f := &cloudRawFlat{w: &cloudRaw{}}
	f.walk(cloudRawRead([]byte(`<?xml version="1.0"?><R xmlns="x"><requestId>q</requestId><set><item><id>i-1</id><tags><item><key>Name</key><value>web</value></item></tags></item></set>
		<empty/><Bucket><Name>a</Name></Bucket><Bucket><Name>b</Name></Bucket><ids><member>1</member><member>2</member></ids></R>`)), "", false)
	g := rawRows(rawAsk{F: func() (l [][]string) {
		for _, r := range f.rows {
			l = append(l, []string{r.path, r.val})
		}
		return
	}()})
	if g != "requestId q\nset[0].id i-1\nset[0].tags[0].key Name\nset[0].tags[0].value web\nBucket[0].Name a\nBucket[1].Name b\nids 1, 2" {
		t.Errorf("%s", g)
	}
}

// A reading too long for one frame is told as far as there is room, the
// short answers whole, and how much was left out is counted.
func TestCloudRawFitsTheFrame(t *testing.T) {
	const things = 90
	withREST(t, func(s restSeen) (int, string, map[string]string) {
		if s.path == "/short" {
			return 200, `{"a":1}`, nil
		}
		l := []string{}
		for i := 0; i < things; i++ {
			fs := []string{}
			for j := 0; j < 60; j++ {
				fs = append(fs, fmt.Sprintf(`"field_%d":"<%s>"`, j, strings.Repeat("v", 40)))
			}
			l = append(l, "{"+strings.Join(fs, ",")+"}")
		}
		return 200, `{"list":[` + strings.Join(l, ",") + `]}`, nil
	})
	prov := &cloudProvider{Read: func(ctx context.Context, k cloudKey, q cloudQuery) any {
		for _, p := range []string{"/long1", "/long2", "/long3", "/short"} {
			restDo(ctx, "GET", "https://api.example.com"+p, nil, nil, "", false)
		}
		return map[string]any{"ok": true}
	}}
	o, b := rawRead(t, prov, nil, cloudQuery{Op: "summary"})
	if len(b) > 900<<10 || len(b) < 500<<10 || len(o.Asks) != 4 || rawRows(o.Asks[3]) != "a 1" {
		t.Fatalf("%d bytes, %d asks", len(b), len(o.Asks))
	}
	for _, a := range o.Asks[:3] {
		if len(a.F) < 500 || len(a.F)+a.Left != things*60 {
			t.Errorf("%s: %d told, %d left", a.N, len(a.F), a.Left)
		}
	}
}

// Each provider's own way to a request is kept: here AI spend's.
func TestCloudRawOfAProvider(t *testing.T) {
	withREST(t, func(s restSeen) (int, string, map[string]string) {
		switch {
		case strings.HasSuffix(s.path, "/credits"):
			return 200, `{"data":{"total_credits":10,"total_usage":4.5}}`, nil
		case strings.HasSuffix(s.path, "/key"):
			return 200, `{"data":{"label":"sk-or-v1-abc...xyz","is_management_key":false}}`, nil
		}
		return 200, `{"data":[]}`, nil
	})
	clean, _, why := cloudProviders["ai"].Check(map[string]string{"p": "openrouter", "token": useORT})
	if why != "" {
		t.Fatal(why)
	}
	o, b := rawRead(t, cloudProviders["ai"], clean, cloudQuery{P: "ai", Op: "summary"})
	if !o.OK || o.Why != "" || !strings.Contains(b, "data.total_credits") || !strings.Contains(b, "data.is_management_key") || strings.Contains(b, useORT) {
		t.Errorf("%s", b)
	}
}

// A text that is JSON itself is told field by field, and what is secret in
// it is hidden there as anywhere; one that only looks like it stays a text.
func TestCloudRawReadsJSONInText(t *testing.T) {
	inner := `[{"at":1,"avg":2.5},{"at":2,"clientSecret":"hush-hush-hush"}]`
	wrap := func(s string, n int) string {
		for ; n > 0; n-- {
			b, _ := json.Marshal(map[string]string{"in": s})
			s = string(b)
		}
		return s
	}
	b, _ := json.Marshal(map[string]any{
		"points": inner, "password": `{"a":"hush-hush-hush"}`, "none": "[]", "addr": "[::]:22", "id": "{not json}", "after": `{"a":1} {"b":2}`,
		"list": []string{`{"x":1}`, "plain"}, "more": wrap(`{"deep":"end"}`, 1),
		"far": wrap(`{"password":"hush-hush-hush"}`, 3), "steep": strings.Repeat(`{"a":`, 70) + `{"password":"hush-hush-hush"}` + strings.Repeat("}", 70),
		"long": `{"password":"hush-hush-hush","b":"` + strings.Repeat("x", cloudRawInnerMax) + `"}`, "link": `{"https://example.com/?sig=hush-hush-hush":1}`,
		"own":      `{"extendedMetadata":{"nested":{"key":"hush-hush-hush","value":"b"}}}`,
		"metadata": map[string]any{"mine": []any{"hush-hush-hush", `{"y":"hush-hush-hush"}`, map[string]string{"z": "hush-hush-hush"}}},
	})
	f := &cloudRawFlat{w: &cloudRaw{}}
	f.walk(cloudRawRead(b), "", false)
	got := map[string]string{}
	for _, r := range f.rows {
		v := r.val
		if r.hid {
			v = "?"
		}
		got[r.path] = v
		if strings.Contains(r.path+r.val, "hush") {
			t.Errorf("told: %s %s", r.path, r.val)
		}
	}
	for k, v := range map[string]string{
		"points[0].at": "1", "points[0].avg": "2.5", "points[1].at": "2", "points[1].clientSecret": "?", "password": "?", "addr": "[::]:22",
		"id": "{not json}", "after": `{"a":1} {"b":2}`, "list[0].x": "1", "list[1]": "plain", "more.in.deep": "end", "metadata.mine[0]": "?",
		"far.in.in.in": "?", "steep": "?", "long": "?", "link.…": "?",
	} {
		if got[k] != v {
			t.Errorf("%s: %q, not %q", k, got[k], v)
		}
	}
	if _, ok := got["none"]; ok {
		t.Error("an empty list is told")
	}
}
