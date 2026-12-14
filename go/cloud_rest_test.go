package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// restSeen: one request as the fake took it.
type restSeen struct {
	method, host, path, query, auth, ifMatch, ctype, body string
}

// restFake: every provider's host on one test server; a request for
// https://<host>/<path> arrives as /<host>/<path>.
type restFake struct {
	mu   sync.Mutex
	seen []restSeen
	h    func(s restSeen) (int, string, map[string]string)
}

func (f *restFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	p := strings.SplitN(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/", 2)
	s := restSeen{method: r.Method, host: p[0], query: r.URL.RawQuery, auth: r.Header.Get("authorization"), ifMatch: r.Header.Get("if-match"), ctype: r.Header.Get("content-type"), body: string(b)}
	if len(p) > 1 {
		s.path = "/" + p[1]
	}
	f.mu.Lock()
	f.seen = append(f.seen, s)
	f.mu.Unlock()
	status, body, head := f.h(s)
	for k, v := range head {
		w.Header().Set(k, v)
	}
	w.WriteHeader(status)
	io.WriteString(w, body)
}

func (f *restFake) all() []restSeen {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]restSeen{}, f.seen...)
}

func withREST(t *testing.T, h func(s restSeen) (int, string, map[string]string)) *restFake {
	f := &restFake{h: h}
	srv := httptest.NewServer(f)
	oldURL, oldWait, oldNow := restURL, restWait, restNow
	restURL = func(u string) string {
		p, err := url.Parse(u)
		if err != nil {
			return u
		}
		return srv.URL + "/" + p.Host + p.EscapedPath() + "?" + p.RawQuery
	}
	restWait = 0
	restNow = func() time.Time { return time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC) }
	t.Cleanup(func() {
		restURL, restWait, restNow = oldURL, oldWait, oldNow
		srv.Close()
	})
	return f
}

func restPEM(t *testing.T, k any) string {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// The keys of the six providers are checked as the site checked them, and
// only their public names are read back.
func TestRESTKeysAreCheckedAsTheSiteChecked(t *testing.T) {
	tokens := map[string][2]string{
		"vul": {"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", "abcdefghijklmnopqrstuvwxyz0123456789"},
		"hz":  {strings.Repeat("aB3", 21) + "x", strings.Repeat("a", 63)},
		"dgo": {"dop_v1_" + strings.Repeat("0f", 32), "dop_v1_" + strings.Repeat("0F", 32)},
		"lin": {strings.Repeat("0f", 32), strings.Repeat("0g", 32)},
	}
	for p, tk := range tokens {
		prov := cloudProviders[p]
		clean, acct, why := prov.Check(map[string]string{"token": "  " + tk[0] + "\n"})
		if why != "" || clean["token"] != tk[0] || clean["tail"] != tk[0][len(tk[0])-4:] || acct != tk[0] {
			t.Errorf("%s: %v %q %q", p, clean, acct, why)
		}
		if len(prov.Public) != 1 || prov.Public[0] != "tail" {
			t.Errorf("%s shows %v", p, prov.Public)
		}
		if _, _, why := prov.Check(map[string]string{"token": tk[1]}); why != "bad-token-shape" {
			t.Errorf("%s took %q", p, tk[1])
		}
	}

	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	key := restPEM(t, rk)
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f := map[string]string{"email": " Dash-Reader@My-Proj-123.iam.gserviceaccount.com ", "project": "My-Proj-123", "key": strings.ReplaceAll(key, "\n", `\n`)}
	clean, acct, why := cloudProviders["gcp"].Check(f)
	if why != "" || clean["email"] != "dash-reader@my-proj-123.iam.gserviceaccount.com" || clean["project"] != "my-proj-123" || acct != "dash-reader@my-proj-123.iam.gserviceaccount.com/my-proj-123" || gcpSigner(clean["key"]) == nil {
		t.Errorf("gcp: %q %q", acct, why)
	}
	for name, bad := range map[string]map[string]string{
		"an EC key":       {"email": f["email"], "project": f["project"], "key": restPEM(t, ek)},
		"a PKCS#1 key":    {"email": f["email"], "project": f["project"], "key": string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rk)}))},
		"another address": {"email": "someone@example.com", "project": f["project"], "key": key},
		"a key cut short": {"email": f["email"], "project": f["project"], "key": key[:200] + "-----END PRIVATE KEY-----"},
	} {
		if _, _, why := cloudProviders["gcp"].Check(bad); why == "" {
			t.Errorf("gcp took %s", name)
		}
	}

	clean, acct, why = cloudProviders["az"].Check(map[string]string{"tenant": "72F988BF-86F1-41AF-91AB-2D7CD011DB47", "client": "AAAAAAAA-0000-4000-8000-000000000001", "secret": " Qx8~Z.secret_value-1234 ", "sub": "1f2e3d4c-5b6a-4789-8abc-def012345678"})
	if why != "" || clean["tenant"] != "72f988bf-86f1-41af-91ab-2d7cd011db47" || clean["secret"] != "Qx8~Z.secret_value-1234" || acct != "aaaaaaaa-0000-4000-8000-000000000001@1f2e3d4c-5b6a-4789-8abc-def012345678" {
		t.Errorf("az: %v %q %q", clean, acct, why)
	}
	if _, _, why := cloudProviders["az"].Check(map[string]string{"tenant": "x", "client": "AAAAAAAA-0000-4000-8000-000000000001", "secret": "short", "sub": "1f2e3d4c-5b6a-4789-8abc-def012345678"}); why != "bad-token-shape" {
		t.Errorf("az took a bad key: %q", why)
	}
}

// A token goes to its provider's own host alone, never across a redirect.
func TestRESTTokensGoToTheirOwnHostAlone(t *testing.T) {
	hosts := map[string]string{"vul": "api.vultr.com", "hz": "api.hetzner.cloud", "dgo": "api.digitalocean.com", "lin": "api.linode.com"}
	tokens := map[string]string{"vul": "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", "hz": strings.Repeat("aB3", 21) + "x", "dgo": "dop_v1_" + strings.Repeat("0f", 32), "lin": strings.Repeat("0f", 32)}
	for p, host := range hosts {
		f := withREST(t, func(s restSeen) (int, string, map[string]string) {
			return 401, `{"error":"unauthorized"}`, nil
		})
		clean, _, _ := cloudProviders[p].Check(map[string]string{"token": tokens[p]})
		k := cloudKey{P: p, ID: "k", F: clean}
		out, _ := cloudProviders[p].Read(context.Background(), k, cloudQuery{P: p, Op: "summary"}).(map[string]any)
		if out["error"] != "bad-key" {
			t.Errorf("%s: %v", p, out)
		}
		seen := f.all()
		if len(seen) == 0 {
			t.Errorf("%s asked nothing", p)
		}
		for _, s := range seen {
			if s.host != host || s.auth != "Bearer "+tokens[p] {
				t.Errorf("%s: %s %s with %q", p, s.method, s.host, s.auth)
			}
		}
	}
	withREST(t, func(s restSeen) (int, string, map[string]string) {
		return 302, "", map[string]string{"location": "https://elsewhere.example/"}
	})
	clean, _, _ := cloudProviders["vul"].Check(map[string]string{"token": tokens["vul"]})
	out, _ := cloudProviders["vul"].Read(context.Background(), cloudKey{P: "vul", ID: "k", F: clean}, cloudQuery{P: "vul", Op: "summary"}).(map[string]any)
	if out["error"] != "unreachable" {
		t.Errorf("a redirect: %v", out)
	}
}

// Google Cloud's token is bought with a JWT the key signs, and spent at
// Compute Engine alone.
func TestGoogleCloudSignsItsOwnToken(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	clean, _, why := cloudProviders["gcp"].Check(map[string]string{"email": "dash-reader@my-proj-123.iam.gserviceaccount.com", "project": "my-proj-123", "key": restPEM(t, rk)})
	if why != "" {
		t.Fatal(why)
	}
	const token = "ya29.c.TEST-access-token-0123456789"
	var jwtErr string
	f := withREST(t, func(s restSeen) (int, string, map[string]string) {
		switch {
		case s.host == "oauth2.googleapis.com" && s.path == "/token":
			jwtErr = restCheckJWT(s.body, &rk.PublicKey)
			return 200, `{"access_token":"` + token + `","expires_in":3599,"token_type":"Bearer"}`, nil
		case s.host == "compute.googleapis.com" && s.path == "/compute/v1/projects/my-proj-123/aggregated/instances":
			return 200, `{"items":{"zones/us-central1-a":{"warning":{"code":"NO_RESULTS_ON_PAGE"}}}}`, nil
		}
		return 404, `{}`, nil
	})
	out, _ := cloudProviders["gcp"].Read(context.Background(), cloudKey{P: "gcp", ID: "k", F: clean}, cloudQuery{P: "gcp", Op: "summary"}).(map[string]any)
	if out["ok"] != true || out["label"] != "my-proj-123" || len(out["instances"].([]any)) != 0 {
		t.Fatalf("summary: %v", out)
	}
	if jwtErr != "" {
		t.Fatal(jwtErr)
	}
	b64 := base64.StdEncoding.EncodeToString(x509.MarshalPKCS1PrivateKey(rk))[:40]
	for _, s := range f.all() {
		if s.host == "compute.googleapis.com" && s.auth != "Bearer "+token {
			t.Errorf("compute asked with %q", s.auth)
		}
		if strings.Contains(s.body, b64) || (s.host == "oauth2.googleapis.com" && s.auth != "") {
			t.Errorf("the key or the token went where it should not: %+v", s)
		}
	}
}

func restCheckJWT(body string, pub *rsa.PublicKey) string {
	q, err := url.ParseQuery(body)
	if err != nil || q.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		return "grant: " + body
	}
	p := strings.Split(q.Get("assertion"), ".")
	if len(p) != 3 {
		return "assertion: " + q.Get("assertion")
	}
	h, _ := base64.RawURLEncoding.DecodeString(p[0])
	c, _ := base64.RawURLEncoding.DecodeString(p[1])
	var claims map[string]any
	json.Unmarshal(c, &claims)
	if string(h) != `{"alg":"RS256","typ":"JWT"}` || claims["iss"] != "dash-reader@my-proj-123.iam.gserviceaccount.com" || claims["aud"] != "https://oauth2.googleapis.com/token" || claims["scope"] != "https://www.googleapis.com/auth/cloud-platform" {
		return "claims: " + string(h) + " " + string(c)
	}
	if iat, exp := claims["iat"].(float64), claims["exp"].(float64); exp-iat != 3600 || math.Abs(iat-float64(time.Now().Unix())) > 60 {
		return "times: " + string(c)
	}
	sig, _ := base64.RawURLEncoding.DecodeString(p[2])
	sum := sha256.Sum256([]byte(p[0] + "." + p[1]))
	if rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) != nil {
		return "signature"
	}
	return ""
}

// restParts: the calls of a batch request, each its request line and body.
func restParts(t *testing.T, s restSeen) [][2]string {
	_, params, err := mime.ParseMediaType(s.ctype)
	if err != nil || !regexp.MustCompile(`^batch_[0-9a-f]{24}$`).MatchString(params["boundary"]) {
		t.Fatalf("batch content type %q", s.ctype)
	}
	r := multipart.NewReader(strings.NewReader(s.body), params["boundary"])
	out := [][2]string{}
	for {
		p, err := r.NextPart()
		if err != nil {
			break
		}
		b, _ := io.ReadAll(p)
		line, rest, _ := strings.Cut(string(b), "\r\n")
		_, body, _ := strings.Cut(rest, "\r\n\r\n")
		out = append(out, [2]string{line, strings.TrimSpace(body)})
	}
	return out
}

func restBatchAnswer(parts []string) (int, string, map[string]string) {
	var b strings.Builder
	for _, p := range parts {
		// no Content-ID: each part is taken by its place
		b.WriteString("--batch_ans\r\nContent-Type: application/http\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + p + "\r\n")
	}
	b.WriteString("--batch_ans--\r\n")
	return 200, b.String(), map[string]string{"content-type": "multipart/mixed; boundary=batch_ans"}
}

// A Google Cloud change goes through the batch endpoint: what is added
// first, waited for, then what is taken away, each with a request ID.
func TestGoogleCloudChangesGoThroughTheBatchEndpoint(t *testing.T) {
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	clean, _, _ := cloudProviders["gcp"].Check(map[string]string{"email": "dash-reader@my-proj-123.iam.gserviceaccount.com", "project": "my-proj-123", "key": restPEM(t, rk)})
	rule := map[string]any{"id": "111", "name": "r1", "network": "https://www.googleapis.com/compute/v1/projects/my-proj-123/global/networks/default", "priority": json.Number("1000"), "direction": "INGRESS",
		"sourceRanges": []any{"1.2.3.4/32"}, "allowed": []any{map[string]any{"IPProtocol": "tcp", "ports": []any{"22"}}}}
	rb, _ := json.Marshal(map[string]any{"items": []any{rule}})
	var batches [][][2]string
	f := withREST(t, func(s restSeen) (int, string, map[string]string) {
		switch {
		case s.host == "oauth2.googleapis.com":
			return 200, `{"access_token":"ya29.c.TEST-access-token-0123456789"}`, nil
		case s.path == "/compute/v1/projects/my-proj-123/global/firewalls":
			return 200, string(rb), nil
		case s.path == "/batch/compute/v1":
			parts := restParts(t, s)
			batches = append(batches, parts)
			if strings.HasPrefix(parts[0][0], "POST ") {
				return restBatchAnswer([]string{`{"name":"operation-1","status":"RUNNING"}`})
			}
			return restBatchAnswer([]string{`{"name":"operation-2","status":"DONE"}`})
		}
		return 404, `{}`, nil
	})
	add, _ := json.Marshal(map[string]any{"proto": "tcp", "from": 443, "to": 443, "src": "5.6.7.8/32", "note": "web"})
	out := cloudProviders["gcp"].Change(context.Background(), cloudKey{P: "gcp", ID: "k", F: clean}, cloudChange{Acct: "k", Set: "projects/my-proj-123/global/networks/default", Kind: "net", Add: []json.RawMessage{add}, Remove: []string{"id:111~" + gcpMark(rule)}})
	if out["ok"] != true || out["added"] != 1 || out["removed"] != 1 {
		t.Fatalf("change: %v (%d requests)", out, len(f.all()))
	}
	if len(batches) != 3 {
		t.Fatalf("%d batches", len(batches))
	}
	uuid := `requestId=[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`
	if !regexp.MustCompile(`^POST /compute/v1/projects/my-proj-123/global/firewalls\?` + uuid).MatchString(batches[0][0][0]) {
		t.Errorf("insert: %q", batches[0][0][0])
	}
	var ins map[string]any
	json.Unmarshal([]byte(batches[0][0][1]), &ins)
	if !regexp.MustCompile(`^dash-[0-9a-f]{16}$`).MatchString(ins["name"].(string)) || ins["network"] != "projects/my-proj-123/global/networks/default" || ins["description"] != "web" || ins["priority"] != 1000.0 ||
		restJSON(ins["sourceRanges"]) != `["5.6.7.8/32"]` || restJSON(ins["allowed"]) != `[{"IPProtocol":"tcp","ports":["443"]}]` {
		t.Errorf("insert body: %s", batches[0][0][1])
	}
	if batches[1][0][0] != "GET /compute/v1/projects/my-proj-123/global/operations/operation-1" {
		t.Errorf("waited with %q", batches[1][0][0])
	}
	if !regexp.MustCompile(`^DELETE /compute/v1/projects/my-proj-123/global/firewalls/r1\?` + uuid).MatchString(batches[2][0][0]) {
		t.Errorf("delete: %q", batches[2][0][0])
	}
}

func restJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// An Azure group is written back as it was read, under If-Match: a change
// made elsewhere in between is refused, and nothing is written.
func TestAzureWritesAGroupBackAsRead(t *testing.T) {
	const sub = "1f2e3d4c-5b6a-4789-8abc-def012345678"
	clean, _, _ := cloudProviders["az"].Check(map[string]string{"tenant": "72f988bf-86f1-41af-91ab-2d7cd011db47", "client": "aaaaaaaa-0000-4000-8000-000000000001", "secret": "Qx8~Z.secret_value*1234", "sub": sub})
	k := cloudKey{P: "az", ID: "k", F: clean}
	nsgID := "/subscriptions/" + sub + "/resourceGroups/rg-web/providers/Microsoft.Network/networkSecurityGroups/nsg-web"
	ssh := map[string]any{"protocol": "Tcp", "sourceAddressPrefix": "1.2.3.4/32", "sourcePortRange": "*", "destinationAddressPrefix": "*", "destinationPortRange": "22", "access": "Allow", "priority": json.Number("100"), "direction": "Inbound", "provisioningState": "Succeeded"}
	group := map[string]any{"id": nsgID, "name": "nsg-web", "etag": `W/"7"`, "location": "eastus", "tags": map[string]any{"env": "web"},
		"properties": map[string]any{"flushConnection": false, "provisioningState": "Succeeded", "securityRules": []any{
			map[string]any{"name": "ssh", "etag": `W/"7"`, "type": "Microsoft.Network/networkSecurityGroups/securityRules", "properties": ssh},
			map[string]any{"name": "out", "etag": `W/"7"`, "properties": map[string]any{"protocol": "*", "sourceAddressPrefix": "*", "sourcePortRange": "*", "destinationAddressPrefix": "*", "destinationPortRange": "*", "access": "Allow", "priority": json.Number("100"), "direction": "Outbound", "provisioningState": "Succeeded"}},
		}}}
	gb, _ := json.Marshal(group)
	put := 200
	var written map[string]any
	var tokenBody string
	f := withREST(t, func(s restSeen) (int, string, map[string]string) {
		switch {
		case s.host == "login.microsoftonline.com":
			tokenBody = s.body
			return 200, `{"token_type":"Bearer","access_token":"eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.test"}`, nil
		case s.method == "GET":
			return 200, string(gb), nil
		case s.method == "PUT":
			json.Unmarshal([]byte(s.body), &written)
			if put != 200 {
				return put, `{"error":{"code":"PreconditionFailed"}}`, nil
			}
			return 200, `{"properties":{"provisioningState":"Succeeded"}}`, nil
		}
		return 404, `{}`, nil
	})
	add, _ := json.Marshal(map[string]any{"proto": "tcp", "from": 443, "to": 443, "src": "5.6.7.8"})
	ch := cloudChange{Acct: "k", Set: nsgID, Kind: "nsg", Add: []json.RawMessage{add}, Remove: []string{"id:ssh~" + azMark(ssh)}}
	out := cloudProviders["az"].Change(context.Background(), k, ch)
	if out["ok"] != true || out["added"] != 1 || out["removed"] != 1 {
		t.Fatalf("change: %v", out)
	}
	if tokenBody != "client_id=aaaaaaaa-0000-4000-8000-000000000001&scope=https%3A%2F%2Fmanagement.azure.com%2F.default&client_secret=Qx8%7EZ.secret_value*1234&grant_type=client_credentials" {
		t.Errorf("token body: %s", tokenBody)
	}
	var w restSeen
	for _, s := range f.all() {
		if s.method == "PUT" {
			w = s
		}
	}
	if w.ifMatch != `W/"7"` || w.path != "/subscriptions/"+sub+"/resourceGroups/rg-web/providers/Microsoft.Network/networkSecurityGroups/nsg-web" || w.query != "api-version=2026-03-01" {
		t.Errorf("written with %+v", w)
	}
	rules := written["properties"].(map[string]any)["securityRules"].([]any)
	if written["location"] != "eastus" || written["id"] != nsgID || restJSON(written["tags"]) != `{"env":"web"}` || written["properties"].(map[string]any)["flushConnection"] != false || len(rules) != 2 {
		t.Fatalf("body: %s", restJSON(written))
	}
	if restJSON(rules[0]) != `{"name":"out","properties":{"access":"Allow","destinationAddressPrefix":"*","destinationPortRange":"*","direction":"Outbound","priority":100,"protocol":"*","sourceAddressPrefix":"*","sourcePortRange":"*"}}` {
		t.Errorf("a rule kept: %s", restJSON(rules[0]))
	}
	nr := rules[1].(map[string]any)
	if !regexp.MustCompile(`^dash-[0-9a-f]{12}$`).MatchString(nr["name"].(string)) || restJSON(nr["properties"]) != `{"access":"Allow","destinationAddressPrefix":"*","destinationPortRange":"443","direction":"Inbound","priority":100,"protocol":"Tcp","sourceAddressPrefix":"5.6.7.8/32","sourcePortRange":"*"}` {
		t.Errorf("the rule added: %s", restJSON(nr))
	}
	put = 412
	if out := cloudProviders["az"].Change(context.Background(), k, ch); out["error"] != "changed" || out["added"] != nil {
		t.Errorf("a stale etag: %v", out)
	}
}

// An Azure operation tries a throttled call again only while its calls stay
// under 44: a detail makes 12 at most.
func TestAzureStaysUnderItsCallCap(t *testing.T) {
	s := &azS{spare: 2}
	if !s.take() || !s.take() || s.take() {
		t.Error("more second tries than were left")
	}
	const sub = "1f2e3d4c-5b6a-4789-8abc-def012345678"
	clean, _, _ := cloudProviders["az"].Check(map[string]string{"tenant": "72f988bf-86f1-41af-91ab-2d7cd011db47", "client": "aaaaaaaa-0000-4000-8000-000000000001", "secret": "Qx8~Z.secret_value-1234", "sub": sub})
	f := withREST(t, func(s restSeen) (int, string, map[string]string) {
		if s.host == "login.microsoftonline.com" {
			return 429, `{"error":"temporarily_unavailable"}`, nil
		}
		return 429, `{"error":{"code":"TooManyRequests"}}`, nil
	})
	out, _ := cloudProviders["az"].Read(context.Background(), cloudKey{P: "az", ID: "k", F: clean}, cloudQuery{P: "az", Op: "detail", Ref: "rg-web/web1/aaaaaaaa-0000-4000-8000-00000000000a"}).(map[string]any)
	if out["error"] != "rate-limited" || len(f.all()) != 2 {
		t.Errorf("a token refused for its rate: %v after %d calls", out, len(f.all()))
	}
	f = withREST(t, func(s restSeen) (int, string, map[string]string) {
		if s.host == "login.microsoftonline.com" {
			return 200, `{"access_token":"eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.test"}`, nil
		}
		return 429, `{"error":{"code":"TooManyRequests"}}`, nil
	})
	out, _ = cloudProviders["az"].Read(context.Background(), cloudKey{P: "az", ID: "k", F: clean}, cloudQuery{P: "az", Op: "detail", Ref: "rg-web/web1/aaaaaaaa-0000-4000-8000-00000000000a"}).(map[string]any)
	if out["error"] != "rate-limited" || len(f.all()) > 12 {
		t.Errorf("detail: %v after %d calls", out, len(f.all()))
	}
}

// What the site's JavaScript did with a provider's words, the helper does
// alike: marks, names in their order, addresses, refs, links, numbers.
func TestRESTWordsAreReadAsTheSiteReadThem(t *testing.T) {
	// marks the site's gcp.js and azure.js gave the same rules
	g := map[string]any{"id": "42", "name": "r", "network": "https://www.googleapis.com/compute/v1/projects/my-proj-123/global/networks/default", "priority": "900", "direction": "ingress",
		"sourceRanges": []any{"10.0.0.0/8", "1.2.3.4/32"}, "sourceTags": []any{"w\u00e9b", `a"b`}, "allowed": []any{map[string]any{"IPProtocol": "UDP", "ports": []any{"53", "1000-2000", json.Number("7")}}, map[string]any{"IPProtocol": "tcp"}, nil}, "disabled": false, "description": "x"}
	a := map[string]any{"protocol": "Tcp", "sourceAddressPrefixes": []any{"198.51.100.0/24", "192.0.2.0/24"}, "sourceApplicationSecurityGroups": []any{map[string]any{"id": "/S/ASG-One"}, "x", nil},
		"destinationPortRanges": []any{"443", json.Number("8443")}, "access": "Allow", "priority": json.Number("120"), "direction": "Inbound", "description": "\u00e9\""}
	for _, c := range [][2]string{{gcpMark(g), "679683b47bf6f8ff20"}, {azMark(a), "32870b8c30851597cd"}, {gcpMark(map[string]any{}), "8a2a6e7853fc9b9003"}, {azMark(map[string]any{}), "f25194aa9b8c32eeeb"}} {
		if c[0] != c[1] {
			t.Errorf("mark %s, want %s", c[0], c[1])
		}
	}
	// a tag that carries an e-mail address (who made the machine) is not
	// passed on; a refusal goes as it is
	if out := cloudBare(map[string]any{"ok": true, "info": map[string]any{"tags": []string{"env=prod", "Owner=ops@example.com", "oracle-tags:CreatedBy=default/a.b@corp.example", "team"}}}); restJSON(out["info"].(map[string]any)["tags"]) != `["env=prod","team"]` {
		t.Errorf("tags: %v", out)
	}
	if out := cloudBare(map[string]any{"ok": false, "error": "gone"}); restJSON(out) != `{"error":"gone","ok":false}` {
		t.Errorf("a refusal: %v", out)
	}
	if k := jsKeysOf([]byte(`{"x":{"b":1,"2":1,"a":1,"1":1,"b":2}}`), "x"); strings.Join(k, ",") != "1,2,b,a" {
		t.Errorf("keys %v", k)
	}
	if z, _ := cloudPlainZero(map[string]any{"a": []any{math.Copysign(0, -1)}}).(map[string]any); math.Signbit(z["a"].([]any)[0].(float64)) {
		t.Error("-0 stays")
	}
	if s := cloudSlice16("a\U0001F600b", 2); s != "a" {
		t.Errorf("slice %q", s)
	}
	if s := jsForm("a b~*\u00e9"); s != "a+b%7E*%C3%A9" {
		t.Errorf("form %q", s)
	}
	for in, want := range map[string]float64{" 12abc": 12, "\ufeff3": 3, "-0.5e1": -5} {
		if f, ok := jsParseFloat(in); !ok || f != want {
			t.Errorf("parseFloat(%q) = %v %v", in, f, ok)
		}
	}
	for _, in := range []string{"Infinity", "1e999", "\u00851", "x"} {
		if _, ok := jsParseFloat(in); ok {
			t.Errorf("parseFloat(%q) is a number", in)
		}
	}
	for in, want := range map[string]string{"::ffff:1.2.3.4": "::ffff:102:304/128", " 1.2.3.4 ": "1.2.3.4/32", "2001:DB8::1/64": "2001:db8::/64", "1.2.3.256": "", "::1.2.3": ""} {
		if got := cloudCIDR46(in); got != want {
			t.Errorf("cidr(%q) = %q, want %q", in, got, want)
		}
	}

	// Azure's next pages: on its own host, under the path first asked
	const path = "/subscriptions/s/providers/Microsoft.Compute/virtualMachines"
	for link, want := range map[string]string{
		"https://management.azure.com" + path + "?api-version=1&$skiptoken=a": "https://management.azure.com" + path + "?api-version=1&$skiptoken=a",
		"https://MANAGEMENT.azure.com:443" + path + "/x?a=1":                  "https://management.azure.com" + path + "/x?a=1",
		"https://management.azure.com.evil.example" + path:                    "",
		"http://management.azure.com" + path:                                  "",
		"https://management.azure.com:8443" + path:                            "",
		"https://u:p@management.azure.com" + path:                             "",
		"https://management.azure.com" + path + "/../../../../x":              "",
		"https://management.azure.com" + path + "/%2e%2e/y":                   "",
		"https://management.azure.com/subscriptions/other":                    "",
		"https://management.azure.com" + path + strings.Repeat("a", 4100):     "",
	} {
		if got := azRoad(link, path); got != want {
			t.Errorf("road(%q) = %q, want %q", link, got, want)
		}
	}

	// a machine's ref: its resource group and name as URL components, then
	// its vmId, read back only as written
	c := &azCreds{sub: "1f2e3d4c-5b6a-4789-8abc-def012345678"}
	ref := azRefOf("rg-\u00e9t\u00e9", "web 1", "aaaaaaaa-0000-4000-8000-00000000000a")
	vm := azByRef(c, ref)
	if ref != "rg-%C3%A9t%C3%A9/web%201/aaaaaaaa-0000-4000-8000-00000000000a" || vm == nil || vm.name != "web 1" ||
		vm.path != "/subscriptions/"+c.sub+"/resourceGroups/rg-%C3%A9t%C3%A9/providers/Microsoft.Compute/virtualMachines/web%201" ||
		vm.id != "/subscriptions/"+c.sub+"/resourceGroups/rg-\u00e9t\u00e9/providers/Microsoft.Compute/virtualMachines/web 1" {
		t.Errorf("ref %q: %+v", ref, vm)
	}
	for _, bad := range []string{"rg-%e6%97%a5/web/aaaaaaaa-0000-4000-8000-00000000000a", "rg/../aaaaaaaa-0000-4000-8000-00000000000a", "rg/web/x", "rg/a%2Fb/aaaaaaaa-0000-4000-8000-00000000000a", "rg./web/aaaaaaaa-0000-4000-8000-00000000000a", "rg/%ZZ/aaaaaaaa-0000-4000-8000-00000000000a"} {
		if azByRef(c, bad) != nil {
			t.Errorf("took %q", bad)
		}
	}
}

// An answer that is not read whole is no answer: never an empty list, nor a
// short one, taken for the whole of an account's.
func TestRESTAnswersCutShortAreNone(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-length", "100")
		w.WriteHeader(200)
		io.WriteString(w, `{"value":[]`)
	}))
	defer srv.Close()
	if r := restDo(context.Background(), "GET", srv.URL, nil, nil, "", false); r.status != 0 || r.j != nil {
		t.Errorf("a body cut off: %+v", r)
	}
	big := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		io.WriteString(w, `{"value":[],"pad":"`)
		io.WriteString(w, strings.Repeat("x", restBodyMax))
		io.WriteString(w, `"}`)
	}))
	defer big.Close()
	if r := restDo(context.Background(), "GET", big.URL, nil, nil, "", false); r.status != 0 || r.j != nil {
		t.Errorf("a body past the most read: status %d", r.status)
	}
}
