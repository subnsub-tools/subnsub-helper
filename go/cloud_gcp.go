package main

/* ── Google Cloud (Compute Engine), read and changed with a service account's JSON key ──

   A port of the site's functions/_lib/gcp.js (2026-11-30 to 2026-12-14),
   answering in its shapes. Two cards use it: Google Cloud (the project's
   instances and what each sent out this month) and Firewalls (the VPC
   firewall rules over each instance, a rule added or taken away).

   Google's APIs take an OAuth access token, and a service account has one
   for a JWT signed with its key's private half (RS256), traded at
   oauth2.googleapis.com. The token (an hour's) goes to
   compute.googleapis.com and monitoring.googleapis.com alone, never across a
   redirect. Google's own error text is not passed on, only which kind of
   refusal it was.

   What is read, for the project the key names:
     instances  instances.aggregatedList, every zone at once, with
                returnPartialSuccess; then machineTypes.get once for each
                predefined machine type among those shown (eight at most).
     traffic    Cloud Monitoring's projects.timeSeries.list of
                compute.googleapis.com/instance/network/sent_bytes_count for
                the instances shown, summed a UTC day at a time over the
                month so far: one request for the whole days, a second for
                today so far.
     firewall   the project's VPC firewall rules (firewalls.list); a disabled
                one lets nothing in and is left out.
     detail     one instance, by the ref the summary gives it (its zone, name
                and id): instances.get, then its last 24 hours from Cloud
                Monitoring, one projects.timeSeries.list a measure.
   No bill and no balance: Google Cloud gives what a project has cost only
   through a billing export to BigQuery.

   What is changed: the rules of one network that apply to every instance on
   it. A rule added is a firewall rule of its own (firewalls.insert); one
   taken away is deleted (firewalls.delete) after its mark is checked. They
   go through Compute Engine's batch endpoint, every insert in one request
   and every delete in a second, and the operations are waited for. An
   instance is started, stopped or reset (instances.start, stop, reset, each
   with a requestId) once instances.get finds it still under its name. */

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	gcpInstancesMax = 40
	// machine types read for their size, at most
	gcpTypesMax   = 8
	gcpTokenURL   = "https://oauth2.googleapis.com/token"
	gcpScope      = "https://www.googleapis.com/auth/cloud-platform"
	gcpGrant      = "urn:ietf:params:oauth:grant-type:jwt-bearer"
	gcpCompute    = "https://compute.googleapis.com/compute/v1/projects/"
	gcpBatch      = "https://compute.googleapis.com/batch/compute/v1"
	gcpMonitoring = "https://monitoring.googleapis.com/v3/projects/"
	gcpSent       = "compute.googleapis.com/instance/network/sent_bytes_count"
	// the most requests one detail makes, second tries included
	gcpDetailMax = 12
)

var (
	// a service account of a project's own, or the default one of Compute
	// Engine or of App Engine
	gcpEmailRe   = regexp.MustCompile(`^(?:[a-z][a-z0-9-]{4,28}[a-z0-9]@[a-z][a-z0-9-]{4,28}[a-z0-9]\.iam|[0-9]{1,20}-compute@developer|[a-z][a-z0-9-]{4,28}[a-z0-9]@appspot)\.gserviceaccount\.com$`)
	gcpProjectRe = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	// a PKCS #8 key in its PEM armour, its base64 broken by any whitespace
	gcpKeyRe = regexp.MustCompile(`^-{5}BEGIN PRIVATE KEY-{5}([A-Za-z0-9+/=` + jsWS + `]+)-{5}END PRIVATE KEY-{5}$`)
	gcpWSRe  = regexp.MustCompile(`[` + jsWS + `]+`)
	// RFC 1035, as Compute Engine names a network, a firewall rule or a
	// machine type
	gcpNameRe   = regexp.MustCompile(`^[a-z](?:[-a-z0-9]{0,61}[a-z0-9])?$`)
	gcpZoneRe   = regexp.MustCompile(`^[a-z][a-z0-9]*(?:-[a-z0-9]+){1,4}$`)
	gcpIDRe     = regexp.MustCompile(`^\d{1,20}$`)
	gcpSetRe    = regexp.MustCompile(`^projects/([a-z][a-z0-9-]{4,28}[a-z0-9])/global/networks/([a-z](?:[-a-z0-9]{0,61}[a-z0-9])?)$`)
	gcpNetURLRe = regexp.MustCompile(`(?:^|/)projects/([a-z][a-z0-9-]{4,28}[a-z0-9])/global/networks/([a-z](?:[-a-z0-9]{0,61}[a-z0-9])?)$`)
	gcpRemoveRe = regexp.MustCompile(`^id:(\d{1,20})~([0-9a-f]{18})$`)
	// an instance as detail and power name it: its zone (63 characters at
	// most), its name and its id
	gcpVMRe = regexp.MustCompile(`^([a-z][a-z0-9]*(?:-[a-z0-9]+){1,4})/([a-z](?:[-a-z0-9]{0,61}[a-z0-9])?)/(\d{1,20})$`)
	// an operation's name, as Compute Engine gives it
	gcpOpRe       = regexp.MustCompile(`^[A-Za-z0-9][-A-Za-z0-9_]{0,99}$`)
	gcpTokenOKRe  = regexp.MustCompile(`^[\x21-\x7e]+$`)
	gcpCustomRe   = regexp.MustCompile(`^(?:[a-z0-9]+-)?custom-(\d{1,3})-(\d{3,7})(?:-ext)?$`)
	gcpSpanRe     = regexp.MustCompile(`^(\d{1,5})(?:-(\d{1,5}))?$`)
	gcpSrcRe      = regexp.MustCompile(`^[0-9a-fA-F.:]+/\d{1,3}$`)
	gcpProtoNumRe = regexp.MustCompile(`^\d{1,3}$`)
	gcpArchRe     = regexp.MustCompile(`^[A-Z0-9_]{1,20}$`)
	gcpDiskTypeRe = regexp.MustCompile(`^[A-Z_]{1,20}$`)
	gcpGBRe       = regexp.MustCompile(`^\d{1,9}$`)
	gcpPrioRe     = regexp.MustCompile(`^\d{1,5}$`)
	gcpBoundRe    = regexp.MustCompile(`(?i)boundary=(?:"([^"]{1,100})"|([^\s;]{1,100}))`)
	gcpPartIDRe   = regexp.MustCompile(`(?i)content-id:\s*<response-([A-Za-z0-9_-]{1,40})>`)
	gcpPartStRe   = regexp.MustCompile(`HTTP/\d(?:\.\d)?\s+(\d{3})`)
	gcpGapRe      = regexp.MustCompile(`\r?\n\r?\n`)
	gcpNotNowRe   = regexp.MustCompile(`^(?:resourceNotReady|RESOURCE_NOT_READY|RESOURCE_NOT_READY_WITH_DETAILS|INCOMPATIBLE_INSTANCE_STATUS|conditionNotMet|CONDITION_NOT_MET)$`)
	// how an operation is waited for: asked after this many times at most, so
	// many milliseconds apart (at a wait of 900)
	gcpSettle = []int{1000, 1500, 2000, 3000, 4000, 5000}
	// Google Cloud's protocol numbers a rule may name; ICMPv6 has only its
	// number, 58
	gcpProtoNum = map[int]string{1: "icmp", 6: "tcp", 17: "udp", 58: "icmp6"}
	gcpVerbs    = map[string]string{"start": "start", "stop": "stop", "reset": "reset"}
	// gcpClock: when a JWT is signed, as Google checks it, whatever moment a
	// reading is for; gcpRand: the random bytes of a request ID, a rule's
	// name and a batch's boundary. The tests set both.
	gcpClock = time.Now
	gcpRand  = func(n int) []byte {
		b := make([]byte, n)
		rand.Read(b)
		return b
	}
	// the RSA OID, as PKCS#8 names the key's algorithm
	gcpRSAOID = []byte{0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01}
)

func init() {
	cloudProviders["gcp"] = &cloudProvider{
		Name:   "Google Cloud",
		Max:    4,
		Check:  gcpCheck,
		Public: []string{"email", "project"},
		Read: func(ctx context.Context, k cloudKey, q cloudQuery) any {
			if q.Svc != "" || q.Region != "" {
				return cloudFail("bad-request")
			}
			x := gcpAt(ctx, k)
			if x == nil {
				return cloudFail("bad-key")
			}
			switch q.Op {
			case "summary":
				return cloudTold(gcpSummary(x))
			case "firewall":
				return cloudTold(gcpFirewall(x))
			case "detail":
				if !cloudRefOK(q.Ref) {
					return cloudFail("bad-request")
				}
				return cloudTold(cloudBare(gcpDetail(x, q.Ref)))
			}
			return cloudFail("bad-request")
		},
		Change: func(ctx context.Context, k cloudKey, c cloudChange) map[string]any {
			if c.Svc != "" || c.Region != "" {
				return cloudFail("bad-request")
			}
			x := gcpAt(ctx, k)
			if x == nil {
				return cloudFail("bad-key")
			}
			return cloudTold(gcpChange(x, c.Set, c.Kind, c.Add, c.Remove))
		},
		Power: func(ctx context.Context, k cloudKey, q cloudQuery) map[string]any {
			if q.Svc != "" || q.Region != "" || !cloudPowerAction[q.Action] || !cloudRefOK(q.Ref) {
				return cloudFail("bad-request")
			}
			x := gcpAt(ctx, k)
			if x == nil {
				return cloudFail("bad-key")
			}
			return cloudTold(gcpPower(x, q.Ref, q.Action))
		},
	}
}

// ── the key ──

// gcpKeyDer: the private key of a JSON key file (PKCS#8), its DER bytes,
// or nil when it is not one. A key pasted with its line breaks still
// written \n, as the JSON file has them, is taken too.
func gcpKeyDer(pem string) []byte {
	if jsLen(pem) > 8000 {
		return nil
	}
	s := jsTrim(strings.ReplaceAll(pem, `\n`, "\n"))
	if jsLen(s) > 4000 {
		return nil
	}
	m := gcpKeyRe.FindStringSubmatch(s)
	if m == nil {
		return nil
	}
	b64 := gcpWSRe.ReplaceAllString(m[1], "")
	der, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		if der, err = base64.RawStdEncoding.DecodeString(b64); err != nil {
			return nil
		}
	}
	if len(der) < 100 || der[0] != 0x30 {
		return nil
	}
	for i := 0; i < 32; i++ {
		if bytes.HasPrefix(der[i:], gcpRSAOID) {
			return der
		}
	}
	return nil
}

// gcpCheck: the service account, its project and the key's private half,
// an RSA key Google signs with; the account and project name the key.
func gcpCheck(f map[string]string) (map[string]string, string, string) {
	c := map[string]string{
		"email":   strings.ToLower(jsTrim(f["email"])),
		"project": strings.ToLower(jsTrim(f["project"])),
		"key":     jsTrim(strings.ReplaceAll(f["key"], `\n`, "\n")),
	}
	m := gcpKeyRe.FindStringSubmatch(c["key"])
	shape := m != nil && jsLen(m[1]) >= 100 && jsLen(m[1]) <= 3950
	if !gcpEmailRe.MatchString(c["email"]) || !gcpProjectRe.MatchString(c["project"]) || !shape || gcpSigner(c["key"]) == nil {
		return nil, "", "bad-token-shape"
	}
	return c, c["email"] + "/" + c["project"], ""
}

// gcpSigner: the key's private half, nil when it is none.
func gcpSigner(pem string) *rsa.PrivateKey {
	der := gcpKeyDer(pem)
	if der == nil {
		return nil
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil
	}
	rk, _ := k.(*rsa.PrivateKey)
	return rk
}

// gcpX: what one operation asks with: the key, the token once bought, and
// every request made so far (a detail stops at gcpDetailMax).
type gcpX struct {
	ctx            context.Context
	email, project string
	key            *rsa.PrivateKey
	now            time.Time
	token          string
	sent           int32
}

func gcpAt(ctx context.Context, k cloudKey) *gcpX {
	key := gcpSigner(k.F["key"])
	if key == nil || !gcpEmailRe.MatchString(k.F["email"]) || !gcpProjectRe.MatchString(k.F["project"]) {
		return nil
	}
	return &gcpX{ctx: ctx, email: k.F["email"], project: k.F["project"], key: key, now: restNow()}
}

// ── calls ──

// gcpRes: an answer: its status, its body as text and as JSON (nil where it
// is none), its type; fail where none came.
type gcpRes struct {
	status int
	j      any
	raw    string
	ctype  string
	fail   bool
}

// send: one request. count false: it was counted already (a detail's
// readings).
func (x *gcpX) send(method, url string, head map[string]string, body string, count bool) gcpRes {
	if count {
		atomic.AddInt32(&x.sent, 1)
	}
	c, cancel := context.WithTimeout(x.ctx, restCallMS)
	defer cancel()
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(c, method, restURL(url), rd)
	if err != nil {
		return gcpRes{fail: true}
	}
	for k, v := range head {
		req.Header.Set(k, v)
	}
	res, err := cloudHTTP.Do(req)
	if err != nil {
		return gcpRes{fail: true}
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return gcpRes{fail: true}
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, restBodyMax+1))
	if err != nil || len(b) > restBodyMax {
		return gcpRes{fail: true}
	}
	return gcpRes{status: res.StatusCode, j: alyJSON(b), raw: string(b), ctype: res.Header.Get("content-type")}
}

// gcpB64u: base64url without padding, as a JWT's parts are written.
func gcpB64u(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// buy: the access token: a JWT signed with the key, traded at the token
// endpoint; tried once more, a little later, where Google throttles it.
func (x *gcpX) buy() map[string]any {
	ask := func() map[string]any {
		iat := gcpClock().Unix()
		var hb, cb strings.Builder
		hb.WriteString(`{"alg":"RS256","typ":"JWT"}`)
		cb.WriteString(`{"iss":`)
		jsString(&cb, x.email)
		cb.WriteString(`,"scope":`)
		jsString(&cb, gcpScope)
		cb.WriteString(`,"aud":`)
		jsString(&cb, gcpTokenURL)
		cb.WriteString(`,"iat":` + strconv.FormatInt(iat, 10) + `,"exp":` + strconv.FormatInt(iat+3600, 10) + `}`)
		input := gcpB64u([]byte(hb.String())) + "." + gcpB64u([]byte(cb.String()))
		sum := sha256.Sum256([]byte(input))
		sig, err := rsa.SignPKCS1v15(nil, x.key, crypto.SHA256, sum[:])
		if err != nil {
			return cloudFail("bad-key")
		}
		r := x.send("POST", gcpTokenURL, map[string]string{"content-type": "application/x-www-form-urlencoded", "accept": "application/json"},
			"grant_type="+jsEncOf(gcpGrant)+"&assertion="+input+"."+gcpB64u(sig), true)
		if r.fail {
			return cloudFail("unreachable")
		}
		j := jObj(r.j)
		if t, ok := j["access_token"].(string); r.status == 200 && ok && len(t) >= 8 && len(t) <= 4096 && gcpTokenOKRe.MatchString(t) {
			x.token = t
			return nil
		}
		// the codes of Google's JWT error table: a key deleted, disabled or
		// not the account's, an account gone
		code, _ := j["error"].(string)
		switch {
		case r.status == 429:
			return cloudFail("rate-limited")
		case code == "invalid_grant" || code == "invalid_client" || code == "unauthorized_client" || code == "disabled_client" || code == "deleted_client" || r.status == 401:
			return cloudFail("bad-key")
		case code == "access_denied" || code == "admin_policy_enforced" || code == "org_internal" || r.status == 403:
			return cloudFail("no-access")
		}
		return cloudFail("refused")
	}
	f := ask()
	if f == nil || f["error"] != "rate-limited" {
		return f
	}
	cloudPause(x.ctx, restWait)
	return ask()
}

// gcpWhy: which kind of refusal a Google API answered: by the reasons it
// names (error.details[] ErrorInfo, and the older error.errors[]), then by
// the status. A rate quota is a 403 rateLimitExceeded on Compute Engine, a
// 429 elsewhere; a resource quota spent is no rate, and waiting does not
// help it.
func gcpWhy(status int, j any) string {
	e := jObj(jObj(j)["error"])
	reasons := []string{}
	for _, l := range [][]any{jArr(e["errors"]), jArr(e["details"])} {
		for _, v := range l {
			if r, ok := jObj(v)["reason"].(string); ok && r != "" {
				reasons = append(reasons, r)
			}
		}
	}
	st, _ := e["status"].(string)
	has := func(set ...string) bool {
		for _, r := range reasons {
			if cloudHas(set, r) {
				return true
			}
		}
		return false
	}
	switch {
	case has("quotaExceeded", "QUOTA_EXCEEDED", "RESOURCE_QUOTA_EXCEEDED"):
		return "refused"
	case status == 429 || st == "RESOURCE_EXHAUSTED" || has("rateLimitExceeded", "userRateLimitExceeded", "RATE_LIMIT_EXCEEDED"):
		return "rate-limited"
	case status == 401 || st == "UNAUTHENTICATED":
		return "bad-key"
	case has("SERVICE_DISABLED", "accessNotConfigured", "BILLING_DISABLED"):
		return "not-open"
	case status == 403 || st == "PERMISSION_DENIED":
		return "no-access"
	}
	return "refused"
}

// api: one call with the token: its body (an object or a list), or the
// refusal, its kind told by how.
func (x *gcpX) api(method, url string, how func(int, any) string, count bool) (any, map[string]any) {
	if how == nil {
		how = gcpWhy
	}
	if f := gcpFree(url); f != nil {
		return nil, f
	}
	r := x.send(method, url, map[string]string{"authorization": "Bearer " + x.token, "accept": "application/json"}, "", count)
	if r.fail {
		return nil, cloudFail("unreachable")
	}
	gcpFreeGot(url, r.j)
	if r.status >= 200 && r.status < 300 && jsObjLike(r.j) {
		return r.j, nil
	}
	return nil, cloudFail(how(r.status, r.j))
}

// Cloud Monitoring is free for so many time series returned a month
// (cloud_free.go). gcpFree takes the first of an answer's before it is asked
// for, and gcpFreeGot the rest once it is known how many there are.
func gcpFree(url string) map[string]any {
	if strings.HasPrefix(url, gcpMonitoring) && !cloudFreeTake("gcp", 1) {
		return cloudFreeOut()
	}
	return nil
}

func gcpFreeGot(url string, j any) {
	if strings.HasPrefix(url, gcpMonitoring) {
		cloudFreeAdd("gcp", int64(len(jArr(jObj(j)["timeSeries"]))-1))
	}
}

// calm: a call Google throttles is tried once more, a little later.
func (x *gcpX) calm(method, url string, how func(int, any) string) (any, map[string]any) {
	d, f := x.api(method, url, how, true)
	if f == nil || f["error"] != "rate-limited" {
		return d, f
	}
	cloudPause(x.ctx, restWait)
	return x.api(method, url, how, true)
}

// gcpQ: a query string, its names in the order given, those with no value
// left out.
func gcpQ(o [][2]string) string {
	l := []string{}
	for _, p := range o {
		if p[1] != "" {
			l = append(l, jsEncOf(p[0])+"="+jsEncOf(p[1]))
		}
	}
	return strings.Join(l, "&")
}

// gcpPage: one page of a list, and its text, for the order of its names.
type gcpPage struct {
	data map[string]any
	raw  []byte
}

// pages: every page of a list, at most max of them. The next page is asked
// for by its token, on the same URL. more: a page was left unread.
func (x *gcpX) pages(url string, params [][2]string, max int) ([]gcpPage, bool, map[string]any) {
	out := []gcpPage{}
	next := ""
	for i := 0; i < max; i++ {
		p := append([][2]string{}, params...)
		if next != "" {
			p = append(p, [2]string{"pageToken", next})
		}
		r, f := x.calmRaw(url+"?"+gcpQ(p), gcpWhy)
		if f != nil {
			return nil, false, f
		}
		d := jObj(r.j)
		if d == nil {
			d = map[string]any{}
		}
		out = append(out, gcpPage{d, []byte(r.raw)})
		next, _ = d["nextPageToken"].(string)
		if next == "" || len(next) > 4096 {
			break
		}
	}
	return out, next != "", nil
}

// calmRaw: a GET as calm asks it, with the answer's text.
func (x *gcpX) calmRaw(url string, how func(int, any) string) (gcpRes, map[string]any) {
	head := map[string]string{"authorization": "Bearer " + x.token, "accept": "application/json"}
	try := func() (gcpRes, map[string]any) {
		if f := gcpFree(url); f != nil {
			return gcpRes{}, f
		}
		r := x.send("GET", url, head, "", true)
		if r.fail {
			return r, cloudFail("unreachable")
		}
		gcpFreeGot(url, r.j)
		if r.status >= 200 && r.status < 300 && jsObjLike(r.j) {
			return r, nil
		}
		return r, cloudFail(how(r.status, r.j))
	}
	r, f := try()
	if f == nil || f["error"] != "rate-limited" {
		return r, f
	}
	cloudPause(x.ctx, restWait)
	return try()
}

// ── the instances ──

// gcpLast: what follows a URL's last slash.
func gcpLast(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return s[strings.LastIndex(s, "/")+1:]
}

// cloudParseMS: Date.parse of an ISO time, in milliseconds; ok false where
// it is none.
func cloudParseMS(v any) (float64, bool) {
	s, ok := v.(string)
	if !ok {
		return 0, false
	}
	for _, l := range []string{time.RFC3339Nano, "2006-01-02T15:04:05Z0700", "2006-01-02T15:04Z07:00", "2006-01-02"} {
		if t, err := time.Parse(l, s); err == nil {
			return float64(t.UnixMilli()), true
		}
	}
	return 0, false
}

type gcpNet struct{ project, name, id string }

func gcpNetOf(v any) *gcpNet {
	s, ok := v.(string)
	if !ok {
		return nil
	}
	m := gcpNetURLRe.FindStringSubmatch(s)
	if m == nil {
		return nil
	}
	return &gcpNet{m[1], m[2], "projects/" + m[1] + "/global/networks/" + m[2]}
}

// gcpVM: an instance as detail and power name it, its zone 63 characters at
// most; nil where it is not one.
func gcpVM(ref string) []string {
	m := gcpVMRe.FindStringSubmatch(ref)
	if m == nil || len(m[1]) > 63 {
		return nil
	}
	return m
}

type gcpIns struct {
	id, ref, name, host, state, zone, typ string
	cpu, mem                              float64
	ip4, ip6, priv                        []string
	created                               int64
	// what a firewall rule picks an instance by: its networks, its network
	// tags, the service account it runs as
	nets      []*gcpNet
	tags, sas []string
}

func gcpOne(o map[string]any) *gcpIns {
	i := &gcpIns{ip4: []string{}, ip6: []string{}, priv: []string{}, tags: []string{}, sas: []string{}}
	for _, v := range jArr(o["networkInterfaces"]) {
		n := jObj(v)
		if n == nil {
			continue
		}
		if s, ok := n["networkIP"].(string); ok && s != "" {
			i.priv = append(i.priv, cloudCut(s, 45))
		}
		if s, ok := n["ipv6Address"].(string); ok && s != "" {
			i.priv = append(i.priv, cloudCut(s, 45))
		}
		for _, a := range jArr(n["accessConfigs"]) {
			if s, ok := jObj(a)["natIP"].(string); ok && s != "" {
				i.ip4 = append(i.ip4, cloudCut(s, 45))
			}
		}
		for _, a := range jArr(n["ipv6AccessConfigs"]) {
			if s, ok := jObj(a)["externalIpv6"].(string); ok && s != "" {
				i.ip6 = append(i.ip6, cloudCut(s, 45))
			}
		}
		if net := gcpNetOf(n["network"]); net != nil {
			dup := false
			for _, m := range i.nets {
				if m.id == net.id {
					dup = true
				}
			}
			if !dup {
				i.nets = append(i.nets, net)
			}
		}
	}
	i.id = o["id"].(string)
	// ref: its zone, name and id, as detail and power take them; "" where
	// one is not as Compute Engine gives it
	if name, ok := o["name"].(string); ok {
		if ref := gcpLast(o["zone"]) + "/" + name + "/" + i.id; gcpVM(ref) != nil {
			i.ref = ref
		}
	}
	i.name = jText(o["name"], 80)
	if i.name == "" {
		i.name = i.id
	}
	i.host = jText(o["hostname"], 120)
	i.state = strings.ToLower(jText(o["status"], 20))
	i.zone = cloudCut(gcpLast(o["zone"]), 40)
	i.typ = cloudCut(gcpLast(o["machineType"]), 64)
	if t, ok := cloudParseMS(o["creationTimestamp"]); ok && t != 0 {
		i.created = int64(math.Floor(t / 1000))
	}
	for _, s := range jArr(jObj(o["tags"])["items"]) {
		if t, ok := s.(string); ok {
			i.tags = append(i.tags, strings.ToLower(t))
		}
	}
	for _, s := range jArr(o["serviceAccounts"]) {
		if e, ok := jObj(s)["email"].(string); ok && e != "" {
			i.sas = append(i.sas, strings.ToLower(e))
		}
	}
	return i
}

// gcpInstances: every zone's instances.
func gcpInstances(x *gcpX) ([]*gcpIns, bool, map[string]any) {
	pages, more, fail := x.pages(gcpCompute+x.project+"/aggregated/instances", [][2]string{{"maxResults", "500"}, {"returnPartialSuccess", "true"}}, 3)
	if fail != nil {
		return nil, false, fail
	}
	list := []*gcpIns{}
	gap := false
	for _, p := range pages {
		if len(jArr(p.data["unreachables"])) > 0 {
			gap = true
		}
		items := jObj(p.data["items"])
		for _, scope := range jsKeysOf(p.raw, "items") {
			for _, v := range jArr(jObj(items[scope])["instances"]) {
				if o := jObj(v); o != nil {
					if id, ok := o["id"].(string); ok && gcpIDRe.MatchString(id) {
						list = append(list, gcpOne(o))
					}
				}
			}
		}
	}
	return list, more || gap, nil
}

// gcpSizes: vCPUs and memory (GB, as Google counts it: 1024 MB) of each
// instance's machine type: a custom one's from its name, a predefined one's
// from machineTypes.get, once a type. One that cannot be read is left at 0.
func gcpSizes(x *gcpX, list []*gcpIns) {
	type tz struct{ typ, zone string }
	want := []tz{}
	seen := map[string]bool{}
	for _, i := range list {
		if m := gcpCustomRe.FindStringSubmatch(i.typ); m != nil {
			c, _ := strconv.Atoi(m[1])
			mb, _ := strconv.Atoi(m[2])
			i.cpu, i.mem = float64(c), cloudR1(float64(mb)/1024)
		} else if !seen[i.typ] && gcpNameRe.MatchString(i.typ) && gcpZoneRe.MatchString(i.zone) {
			seen[i.typ] = true
			want = append(want, tz{i.typ, i.zone})
		}
	}
	if len(want) > gcpTypesMax {
		want = want[:gcpTypesMax]
	}
	type size struct{ cpu, mem float64 }
	got := map[string]size{}
	var mu sync.Mutex
	cloudEach(len(want), len(want), func(n int) {
		d, f := x.calm("GET", gcpCompute+x.project+"/zones/"+want[n].zone+"/machineTypes/"+want[n].typ, nil)
		if f != nil {
			return
		}
		o := jObj(d)
		mu.Lock()
		got[want[n].typ] = size{jFin(o["guestCpus"]), cloudR1(jFin(o["memoryMb"]) / 1024)}
		mu.Unlock()
	})
	for _, i := range list {
		if s, ok := got[i.typ]; ok {
			i.cpu, i.mem = s.cpu, s.mem
		}
	}
}

// gcpTraffic: what each instance shown sent this month, a UTC day at a time
// (bytes): days, and how many there are in the month. A day with no reading
// is null, not 0.
func gcpTraffic(x *gcpX, list []*gcpIns) (map[string][]any, int, map[string]any) {
	startMS, days := cloudMonth(x.now)
	start := float64(startMS)
	u := x.now.UTC()
	todayMS := time.Date(u.Year(), u.Month(), u.Day(), 0, 0, 0, 0, time.UTC).UnixMilli()
	now := float64(x.now.UnixMilli())
	// the whole days so far, then today's part; the interval read is open at
	// its start, and each period holds exactly one day
	type ask struct{ from, to, period int64 }
	asks := []ask{}
	if todayMS > startMS {
		asks = append(asks, ask{startMS, todayMS, 86400})
	}
	if part := cloudFloorDiv(x.now.UnixMilli()-todayMS, 1000); part >= 60 {
		asks = append(asks, ask{todayMS, todayMS + part*1000, part})
	}
	ids := make([]string, len(list))
	for n, i := range list {
		ids[n] = `"` + i.id + `"`
	}
	type got struct {
		pages []gcpPage
		fail  map[string]any
	}
	res := make([]got, len(asks))
	cloudEach(len(asks), len(asks), func(n int) {
		a := asks[n]
		p, _, f := x.pages(gcpMonitoring+x.project+"/timeSeries", [][2]string{
			{"filter", `metric.type = "` + gcpSent + `" AND resource.type = "gce_instance" AND resource.labels.instance_id = one_of(` + strings.Join(ids, ", ") + `)`},
			{"interval.startTime", cloudISOs(a.from / 1000)}, {"interval.endTime", cloudISOs(a.to / 1000)},
			{"aggregation.alignmentPeriod", strconv.FormatInt(a.period, 10) + "s"}, {"aggregation.perSeriesAligner", "ALIGN_SUM"}, {"view", "FULL"},
		}, 3)
		res[n] = got{p, f}
	})
	for _, r := range res {
		if r.fail != nil {
			return nil, 0, r.fail
		}
	}
	out := map[string][]any{}
	// an instance has a series for each value of the metric's label
	// loadbalanced: they are added up
	for _, r := range res {
		for _, page := range r.pages {
			for _, sv := range jArr(page.data["timeSeries"]) {
				s := jObj(sv)
				id, ok := jObj(jObj(s["resource"])["labels"])["instance_id"].(string)
				if !ok || !gcpIDRe.MatchString(id) {
					continue
				}
				for _, pv := range jArr(s["points"]) {
					p := jObj(pv)
					end, eok := cloudParseMS(jObj(p["interval"])["endTime"])
					if !eok {
						continue
					}
					at := math.Floor((end - 1 - start) / cloudDayMS)
					if !(end > start && end <= now && at >= 0 && at < float64(days)) {
						continue
					}
					v := jObj(p["value"])
					row := out[id]
					if row == nil {
						row = make([]any, days)
						out[id] = row
					}
					val := 0.0
					if iv, has := v["int64Value"]; has && iv != nil {
						val = cloudFin(jsStringOf(iv))
					} else {
						val = jFin(v["doubleValue"])
					}
					prev, _ := row[int(at)].(float64)
					row[int(at)] = prev + math.Max(0, val)
				}
			}
		}
	}
	return out, days, nil
}

func gcpSummary(x *gcpX) map[string]any {
	if f := x.buy(); f != nil {
		return f
	}
	ins, more, fail := gcpInstances(x)
	if fail != nil {
		return fail
	}
	shown := ins
	if len(shown) > gcpInstancesMax {
		shown = shown[:gcpInstancesMax]
	}
	var (
		days   map[string][]any
		n      int
		trFail map[string]any
		wg     sync.WaitGroup
	)
	wg.Add(1)
	go func() { defer wg.Done(); gcpSizes(x, shown) }()
	if len(shown) > 0 {
		days, n, trFail = gcpTraffic(x, shown)
	}
	wg.Wait()
	u := x.now.UTC()
	list := []any{}
	for _, i := range shown {
		o := map[string]any{"id": i.id, "ref": i.ref, "name": i.name, "state": i.state, "zone": i.zone, "type": i.typ, "cpu": i.cpu, "mem": i.mem,
			"ip4": i.ip4, "ip6": i.ip6, "priv": i.priv, "charge": "postpaid", "expires": 0, "created": i.created, "out": nil}
		if days != nil {
			row := days[i.id]
			daily := make([]any, n)
			some := false
			sum := 0.0
			for k := range daily {
				if k < len(row) {
					if f, ok := row[k].(float64); ok {
						daily[k] = jsRound(f)
						sum += daily[k].(float64)
						some = true
					}
				}
			}
			o["daily"] = daily
			if some {
				o["out"] = sum
			}
		}
		list = append(list, o)
	}
	out := map[string]any{"ok": true, "region": "", "captured_at": x.now.Unix(), "year": u.Year(), "month": int(u.Month()), "label": x.project,
		"instances": list, "count": len(ins), "more": more}
	if trFail != nil {
		out["traffic_error"] = trFail["error"]
	}
	return out
}

// ── rules ──

func gcpIngress(f map[string]any) bool {
	d := "INGRESS"
	if jsTrue(f["direction"]) {
		d = jsStringOf(f["direction"])
	}
	return strings.ToUpper(d) == "INGRESS"
}

func gcpTargeted(f map[string]any) bool {
	return len(jArr(f["targetTags"])) > 0 || len(jArr(f["targetServiceAccounts"])) > 0
}

func gcpPrio(f map[string]any) float64 {
	if p := f["priority"]; p == nil || p == "" {
		return 1000
	}
	return jFin(f["priority"])
}

func gcpSameNet(n *gcpNet, f map[string]any) bool {
	m := gcpNetOf(f["network"])
	return m != nil && m.id == n.id
}

// gcpSources: a rule that names no source of any kind is open to every IPv4
// address (0.0.0.0/0), as Google Cloud takes it.
func gcpSources(f map[string]any) []any {
	if len(jArr(f["sourceRanges"])) > 0 || len(jArr(f["sourceTags"])) > 0 || len(jArr(f["sourceServiceAccounts"])) > 0 {
		return jArr(f["sourceRanges"])
	}
	return []any{"0.0.0.0/0"}
}

func gcpProto(p any) string {
	s := ""
	if p != nil {
		s = strings.ToLower(jsTrim(jsStringOf(p)))
	}
	if gcpProtoNumRe.MatchString(s) {
		n, _ := strconv.Atoi(s)
		if w, ok := gcpProtoNum[n]; ok {
			return w
		}
		return "p" + strconv.Itoa(n)
	}
	if cloudProtoNameRe.MatchString(s) {
		return s
	}
	return "p" + cloudCut(s, 8)
}

// gcpSpan: a port or a range as a rule writes it ("22", "1000-2000"):
// from, to (nil and nil for every port); ok false when it is no port.
func gcpSpan(p any) (from, to any, ok bool) {
	s := ""
	if p != nil {
		s = jsTrim(jsStringOf(p))
	}
	m := gcpSpanRe.FindStringSubmatch(s)
	if m == nil {
		return nil, nil, false
	}
	a, _ := strconv.Atoi(m[1])
	b := a
	if m[2] != "" {
		b, _ = strconv.Atoi(m[2])
	}
	if a > 65535 || b > 65535 || b < a {
		return nil, nil, false
	}
	if a <= 1 && b >= 65535 {
		return nil, nil, true
	}
	return a, b, true
}

func gcpCIDR(v any) string {
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return cloudCIDR(s)
}

// gcpStrings: the values of a list as String(v), sorted.
func gcpStrings(v any) []any {
	l := []string{}
	for _, e := range jArr(v) {
		l = append(l, jsStringOf(e))
	}
	sort.Strings(l)
	out := make([]any, len(l))
	for i, s := range l {
		out[i] = s
	}
	return out
}

// gcpMark: what a rule lets in, as Google Cloud keeps it: a rule edited in
// place keeps its id, so a removal names this too. Its name, note and
// logging are not in it.
func gcpMark(f map[string]any) string {
	l := []any{}
	for _, k := range []string{"direction", "priority", "network", "sourceRanges", "destinationRanges", "sourceTags", "sourceServiceAccounts", "targetTags", "targetServiceAccounts", "allowed", "denied", "disabled"} {
		v := f[k]
		switch k {
		case "allowed", "denied":
			es := []string{}
			for _, e := range jArr(v) {
				eo := jObj(e)
				p := ""
				if eo != nil && eo["IPProtocol"] != nil {
					p = jsStringOf(eo["IPProtocol"])
				}
				es = append(es, jsStringify([]any{strings.ToLower(p), gcpStrings(eo["ports"])}))
			}
			sort.Strings(es)
			o := make([]any, len(es))
			for i, s := range es {
				o[i] = s
			}
			l = append(l, o)
		case "direction":
			d := "INGRESS"
			if jsTrue(v) {
				d = jsStringOf(v)
			}
			l = append(l, strings.ToUpper(d))
		case "priority":
			l = append(l, gcpPrio(f))
		case "disabled":
			l = append(l, v == true)
		case "network":
			if n := gcpNetOf(v); n != nil {
				l = append(l, n.id)
			} else {
				l = append(l, jText(v, 300))
			}
		default:
			l = append(l, gcpStrings(v))
		}
	}
	return sha256Hex(jsStringify(l))[:18]
}

// gcpEditable: a rule this card writes again or takes away: one source
// address block, one allowed protocol with one port or range at most,
// nothing more. The rest are shown, never changed (lim).
func gcpEditable(f map[string]any) bool {
	if gcpTargeted(f) || len(jArr(f["denied"])) > 0 || len(jArr(f["destinationRanges"])) > 0 || len(jArr(f["sourceTags"])) > 0 || len(jArr(f["sourceServiceAccounts"])) > 0 {
		return false
	}
	s, a := jArr(f["sourceRanges"]), jArr(f["allowed"])
	if len(s) != 1 || gcpCIDR(s[0]) == "" || len(a) != 1 || !jsObjLike(a[0]) {
		return false
	}
	p := jArr(jObj(a[0])["ports"])
	if len(p) == 0 {
		return true
	}
	_, _, ok := gcpSpan(p[0])
	return len(p) == 1 && ok
}

// gcpRows: a rule as the card reads it: one row for each source and each
// protocol and port range it names, all under the rule's own ref.
func gcpRows(f map[string]any, ed bool) []any {
	ref := "id:" + jsStringOf(f["id"]) + "~" + gcpMark(f)
	type src struct{ src, kind string }
	srcs := []src{}
	for _, s := range gcpSources(f) {
		if n := gcpCIDR(s); n != "" {
			srcs = append(srcs, src{n, "cidr"})
		} else {
			srcs = append(srcs, src{jText(s, 60), "other"})
		}
	}
	for _, s := range jArr(f["sourceTags"]) {
		srcs = append(srcs, src{jText(s, 64), "tag"})
	}
	// instances that run as a service account, as a group is a set of
	// instances
	for _, s := range jArr(f["sourceServiceAccounts"]) {
		srcs = append(srcs, src{jText(s, 120), "group"})
	}
	note, prio := jText(f["description"], 200), gcpPrio(f)
	out := []any{}
	for _, part := range []struct {
		list []any
		deny bool
	}{{jArr(f["allowed"]), false}, {jArr(f["denied"]), true}} {
		for _, ev := range part.list {
			e := jObj(ev)
			if !jsObjLike(ev) {
				continue
			}
			proto := gcpProto(e["IPProtocol"])
			type span struct{ from, to any }
			spans := []span{}
			if ps := jArr(e["ports"]); len(ps) > 0 {
				for _, p := range ps {
					if a, b, ok := gcpSpan(p); ok {
						spans = append(spans, span{a, b})
					}
				}
			} else {
				spans = []span{{nil, nil}}
			}
			for _, s := range srcs {
				for _, sp := range spans {
					r := map[string]any{"ref": ref, "proto": proto, "from": sp.from, "to": sp.to, "src": s.src, "kind": s.kind, "note": note, "prio": prio}
					if part.deny {
						r["deny"] = true
					}
					if !ed {
						r["lim"] = true
					}
					out = append(out, r)
				}
			}
		}
	}
	return out
}

func gcpByPrio(l []map[string]any) {
	sort.SliceStable(l, func(a, b int) bool {
		pa, pb := gcpPrio(l[a]), gcpPrio(l[b])
		if pa != pb {
			return pa < pb
		}
		return jStr(l[a]["name"]) < jStr(l[b]["name"])
	})
}

// gcpFirewalls: the project's firewall rules.
func gcpFirewalls(x *gcpX) ([]map[string]any, bool, map[string]any) {
	pages, more, fail := x.pages(gcpCompute+x.project+"/global/firewalls", [][2]string{{"maxResults", "500"}}, 3)
	if fail != nil {
		return nil, false, fail
	}
	list := []map[string]any{}
	for _, p := range pages {
		for _, v := range jArr(p.data["items"]) {
			f := jObj(v)
			id, iok := f["id"].(string)
			name, nok := f["name"].(string)
			if f != nil && iok && gcpIDRe.MatchString(id) && nok && gcpNameRe.MatchString(name) {
				list = append(list, f)
			}
		}
	}
	return list, more, nil
}

// gcpFirewall: each instance's networks and the rules over it. Two kinds of
// set: a network's own (net: the rules that apply to every instance on it,
// the ones this card changes), and, for the instances the same tag- or
// service-account-targeted rules apply to, those rules (tag: shown, never
// changed). A network of another project (Shared VPC) has its rules there:
// not read.
func gcpFirewall(x *gcpX) map[string]any {
	if f := x.buy(); f != nil {
		return f
	}
	var (
		ins     []*gcpIns
		insMore bool
		insF    map[string]any
		fws     []map[string]any
		fwF     map[string]any
		wg      sync.WaitGroup
	)
	wg.Add(2)
	go func() { defer wg.Done(); ins, insMore, insF = gcpInstances(x) }()
	go func() { defer wg.Done(); fws, _, fwF = gcpFirewalls(x) }()
	wg.Wait()
	if insF != nil {
		return insF
	}
	shown := ins
	if len(shown) > gcpInstancesMax {
		shown = shown[:gcpInstancesMax]
	}
	type set struct {
		id, kind, name string
		of             []string
		net            *gcpNet
		hit            []map[string]any
		names          []string
		rules          []any
		err            string
	}
	sets := []*set{}
	byID := map[string]*set{}
	setOf := func(s *set) *set {
		if o := byID[s.id]; o != nil {
			return o
		}
		sets = append(sets, s)
		byID[s.id] = s
		return s
	}
	machines := []map[string]any{}
	for _, i := range shown {
		m := map[string]any{"key": i.id, "name": i.name, "host": i.host, "state": i.state, "shape": i.typ, "ad": i.zone, "ip4": i.ip4, "ip6": i.ip6, "priv": i.priv}
		in := []string{}
		for _, n := range i.nets {
			s := setOf(&set{id: n.id, kind: "net", name: n.name, of: []string{}, net: n})
			s.of = append(s.of, i.id)
			in = append(in, n.id)
		}
		m["sets"] = in
		machines = append(machines, m)
	}
	rules := []map[string]any{}
	if fwF == nil {
		for _, f := range fws {
			if gcpIngress(f) && f["disabled"] != true {
				rules = append(rules, f)
			}
		}
	}
	for _, s := range append([]*set{}, sets...) {
		if s.net.project != x.project {
			s.err = "no-access"
			continue
		}
		if fwF != nil {
			s.err, _ = fwF["error"].(string)
			continue
		}
		mine := []map[string]any{}
		for _, f := range rules {
			if !gcpTargeted(f) && gcpSameNet(s.net, f) {
				mine = append(mine, f)
			}
		}
		gcpByPrio(mine)
		s.rules = []any{}
		for _, f := range mine {
			s.rules = append(s.rules, gcpRows(f, gcpEditable(f))...)
		}
	}
	if fwF == nil {
		for k, i := range shown {
			hit := []map[string]any{}
			for _, f := range rules {
				if !gcpTargeted(f) {
					continue
				}
				on := false
				for _, n := range i.nets {
					if gcpSameNet(n, f) {
						on = true
					}
				}
				picked := false
				for _, g := range jArr(f["targetTags"]) {
					if cloudHas(i.tags, strings.ToLower(jsStringOf(g))) {
						picked = true
					}
				}
				for _, a := range jArr(f["targetServiceAccounts"]) {
					if cloudHas(i.sas, strings.ToLower(jsStringOf(a))) {
						picked = true
					}
				}
				if on && picked {
					hit = append(hit, f)
				}
			}
			if len(hit) == 0 {
				continue
			}
			gcpByPrio(hit)
			fids := []string{}
			for _, f := range hit {
				fids = append(fids, jsStringOf(f["id"]))
			}
			sort.Strings(fids)
			id := "tag:" + sha256Hex(strings.Join(fids, ","))[:16]
			s := setOf(&set{id: id, kind: "tag", of: []string{}, hit: hit, names: []string{}})
			s.of = append(s.of, i.id)
			machines[k]["sets"] = append(machines[k]["sets"].([]string), id)
			// named by what picks its instances out: the tags, and the service
			// accounts by their names alone
			for _, f := range hit {
				for _, g := range jArr(f["targetTags"]) {
					if t := strings.ToLower(jsStringOf(g)); cloudHas(i.tags, t) {
						s.names = append(s.names, cloudCut(t, 64))
					}
				}
				for _, a := range jArr(f["targetServiceAccounts"]) {
					if t := strings.ToLower(jsStringOf(a)); cloudHas(i.sas, t) {
						s.names = append(s.names, cloudCut(strings.SplitN(t, "@", 2)[0], 64))
					}
				}
			}
		}
		for _, s := range sets {
			if s.kind == "tag" {
				s.rules = []any{}
				for _, f := range s.hit {
					s.rules = append(s.rules, gcpRows(f, false)...)
				}
			}
		}
	}
	partial := ""
	outSets := []any{}
	for _, s := range sets {
		o := map[string]any{"id": s.id, "kind": s.kind, "of": s.of}
		if s.kind == "tag" {
			uniq := []string{}
			for _, n := range s.names {
				cloudKeep(&uniq, n)
			}
			sort.Strings(uniq)
			o["name"] = cloudSlice16(strings.Join(uniq, ", "), 120)
			// a tag's rules are shown, never changed: no rule is added there
			// either
			o["fixed"] = true
		} else {
			o["name"] = cloudCut(s.name, 80)
		}
		if s.err != "" {
			o["error"] = s.err
			if partial == "" {
				partial = s.err
			}
		} else {
			o["rules"] = s.rules
		}
		outSets = append(outSets, o)
	}
	ms := make([]any, len(machines))
	for i, m := range machines {
		ms[i] = m
	}
	// more: instances past those shown too, as a rule of their network
	// reaches them all the same
	return map[string]any{"ok": true, "region": "", "captured_at": x.now.Unix(), "machines": ms, "sets": outSets, "partial": partial, "count": len(ins), "more": insMore || len(ins) > gcpInstancesMax}
}

// gcpRule: a rule from the card, as firewalls.insert takes it (without its
// name and network); nil when it is not one this card makes. A VPC firewall
// rule takes no ICMP type, and its icmp is IPv4's alone (ICMPv6 is protocol
// 58).
func gcpRule(raw json.RawMessage) map[string]any {
	x, ok := cloudRuleOf(raw)
	if !ok {
		return nil
	}
	proto, _ := x.Proto.(string)
	P := map[string]string{"tcp": "tcp", "udp": "udp", "icmp": "icmp", "icmp6": "58", "all": "all"}[proto]
	if P == "" {
		return nil
	}
	s, _ := x.Src.(string)
	src := ""
	if gcpSrcRe.MatchString(jsTrim(s)) {
		src = cloudCIDR(s)
	}
	if src == "" {
		return nil
	}
	v6 := strings.Contains(src, ":")
	if (proto == "icmp" && v6) || (proto == "icmp6" && !v6) {
		return nil
	}
	if l, ok := x.Icmp.([]any); ok {
		for _, v := range l {
			if v != nil {
				return nil
			}
		}
	}
	e := map[string]any{"IPProtocol": P}
	// no ports named is every port, as a rule with no ports is
	if (proto == "tcp" || proto == "udp") && !(x.From == nil && x.To == nil) {
		f, fok := jsPlus(x.From)
		t, tok := jsPlus(x.To)
		if !fok || !tok || !(f >= 1 && t >= f && t <= 65535) || f != math.Trunc(f) || t != math.Trunc(t) {
			return nil
		}
		if f == t {
			e["ports"] = []any{jsNum(f)}
		} else {
			e["ports"] = []any{jsNum(f) + "-" + jsNum(t)}
		}
	}
	// a copied rule keeps its priority; a new one takes Google Cloud's
	// default, 1000 (lower is stronger)
	prio := 1000.0
	if x.Prio != nil {
		if f, ok := jNum(x.Prio); ok {
			prio = f
		} else if s, ok := x.Prio.(string); ok && gcpPrioRe.MatchString(s) {
			prio, _ = strconv.ParseFloat(s, 64)
		} else {
			return nil
		}
	}
	if !(prio >= 0 && prio <= 65535) || prio != math.Trunc(prio) {
		return nil
	}
	r := map[string]any{"direction": "INGRESS", "priority": prio, "sourceRanges": []any{src}, "allowed": []any{e}}
	note, _ := x.Note.(string)
	if n := cloudCut16(note, 200); n != "" {
		r["description"] = n
	}
	return r
}

// gcpLets: an enforced rule there that lets in what one being added would,
// and no less: the same protocol and ports from the same address block
// (among others, if it names more), allowed, held to no destination, at a
// priority as strong.
func gcpLets(f, w map[string]any) bool {
	if f == nil || !gcpIngress(f) || f["disabled"] == true || gcpTargeted(f) || len(jArr(f["denied"])) > 0 || len(jArr(f["destinationRanges"])) > 0 || gcpPrio(f) > jFin(w["priority"]) {
		return false
	}
	want := jArr(w["sourceRanges"])[0]
	from := false
	for _, s := range gcpSources(f) {
		if gcpCIDR(s) == want {
			from = true
		}
	}
	if !from {
		return false
	}
	a := jObj(jArr(w["allowed"])[0])
	p := gcpProto(a["IPProtocol"])
	var wa, wb any
	if ps := jArr(a["ports"]); len(ps) > 0 {
		wa, wb, _ = gcpSpan(ps[0])
	}
	for _, ev := range jArr(f["allowed"]) {
		e := jObj(ev)
		if e == nil || gcpProto(e["IPProtocol"]) != p {
			continue
		}
		if ps := jArr(e["ports"]); len(ps) > 0 {
			for _, x := range ps {
				if a, b, ok := gcpSpan(x); ok && a == wa && b == wb {
					return true
				}
			}
		} else if wa == nil {
			return true
		}
	}
	return false
}

func gcpUUID() string {
	b := gcpRand(16)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// gcpPart: one answer of a batch.
type gcpPart struct {
	status int
	j      any
}

// gcpUnbatch: the parts of a batch's answer by their Content-ID
// (response-<id>), or by their place when they carry none. nil when it is
// no multipart answer.
func gcpUnbatch(raw, ctype string) map[string]gcpPart {
	b := gcpBoundRe.FindStringSubmatch(ctype)
	if b == nil {
		return nil
	}
	bound := b[1]
	if bound == "" {
		bound = b[2]
	}
	out := map[string]gcpPart{}
	for n, chunk := range strings.Split(raw, "--"+bound) {
		if n == 0 || strings.HasPrefix(chunk, "--") {
			continue
		}
		id := gcpPartIDRe.FindStringSubmatch(chunk)
		st := gcpPartStRe.FindStringSubmatchIndex(chunk)
		if st == nil {
			continue
		}
		code, _ := strconv.Atoi(chunk[st[2]:st[3]])
		rest := chunk[st[0]:]
		var j any
		if g := gcpGapRe.FindStringIndex(rest); g != nil {
			j = alyJSON([]byte(jsTrim(rest[g[1]:])))
		}
		key := "#" + strconv.Itoa(n-1)
		if id != nil {
			key = id[1]
		}
		out[key] = gcpPart{code, j}
	}
	return out
}

// gcpCall: one call of a batch.
type gcpCall struct {
	id, method, path string
	body             map[string]any
}

// viaBatch: calls as one body for the batch endpoint, each named by its id.
func (x *gcpX) viaBatch(calls []gcpCall) gcpRes {
	B := "batch_" + hex.EncodeToString(gcpRand(12))
	var b strings.Builder
	for _, c := range calls {
		b.WriteString("--" + B + "\r\nContent-Type: application/http\r\nContent-Transfer-Encoding: binary\r\nContent-ID: <" + c.id + ">\r\n\r\n" + c.method + " " + c.path + "\r\n")
		if c.body != nil {
			j, _ := ociJSON(c.body)
			b.WriteString("Content-Type: application/json; charset=UTF-8\r\n\r\n" + string(j))
		}
		b.WriteString("\r\n")
	}
	b.WriteString("--" + B + "--\r\n")
	return x.send("POST", gcpBatch, map[string]string{"authorization": "Bearer " + x.token, "content-type": "multipart/mixed; boundary=" + B, "accept": "multipart/mixed"}, b.String(), true)
}

// batch: calls sent together in one request to the batch endpoint. done:
// "done", "gone" or "" each; run: an operation still being carried out, by
// its name, or "". A call is done when it is answered with an operation that
// is DONE without errors, or one still PENDING or RUNNING (named in run); an
// answer that is no operation, or one with errors, is a refusal. A part
// refused for its rate is sent again once, a little later (with its
// requestId, so an insert is not made twice); any other refusal ends it,
// what was done before kept. A delete of a rule no longer there is "gone".
func (x *gcpX) batch(calls []gcpCall, del bool) ([]string, []string, map[string]any) {
	done, run := make([]string, len(calls)), make([]string, len(calls))
	todo := make([]int, len(calls))
	for n := range todo {
		todo[n] = n
	}
	var fail map[string]any
	for round := 0; round < 2 && len(todo) > 0; round++ {
		if round > 0 {
			cloudPause(x.ctx, restWait)
		}
		send := make([]gcpCall, len(todo))
		for k, n := range todo {
			send[k] = calls[n]
		}
		r := x.viaBatch(send)
		if r.fail {
			return done, run, cloudFail("unreachable")
		}
		if r.status < 200 || r.status >= 300 {
			fail = cloudFail(gcpWhy(r.status, r.j))
			if fail["error"] == "rate-limited" {
				continue
			}
			return done, run, fail
		}
		parts := gcpUnbatch(r.raw, r.ctype)
		if parts == nil {
			return done, run, cloudFail("refused")
		}
		again := []int{}
		fail = nil
		for k, n := range todo {
			p, ok := parts[calls[n].id]
			if !ok {
				p, ok = parts["#"+strconv.Itoa(k)]
			}
			if !ok {
				if fail == nil {
					fail = cloudFail("refused")
				}
				continue
			}
			op := jObj(p.j)
			erred := len(jArr(jObj(op["error"])["errors"])) > 0
			if p.status >= 200 && p.status < 300 {
				name, _ := op["name"].(string)
				switch {
				case !erred && op["status"] == "DONE":
					done[n] = "done"
				case !erred && (op["status"] == "PENDING" || op["status"] == "RUNNING") && gcpOpRe.MatchString(name):
					done[n], run[n] = "done", name
				default:
					if fail == nil {
						fail = cloudFail("refused")
					}
				}
				continue
			}
			if del && p.status == 404 {
				done[n] = "gone"
				continue
			}
			e := gcpWhy(p.status, p.j)
			// an insert refused as written: the rule could not be written as
			// given
			if e == "rate-limited" {
				again = append(again, n)
			} else if fail == nil {
				if !del && p.status == 400 {
					e = "bad-rule"
				}
				fail = cloudFail(e)
			}
		}
		if fail != nil {
			return done, run, fail
		}
		todo = again
		if len(todo) > 0 {
			fail = cloudFail("rate-limited")
		}
	}
	if len(todo) == 0 {
		fail = nil
	}
	return done, run, fail
}

// settle: operations being carried out, asked after until each is DONE, at
// most len(gcpSettle) times: "done", "bad" or "run" each. One DONE with
// errors is bad: what it was to do was not done.
func (x *gcpX) settle(names []string) (map[string]string, map[string]any) {
	state := map[string]string{}
	for _, n := range names {
		state[n] = "run"
	}
	for _, ms := range gcpSettle {
		run := []string{}
		for _, n := range names {
			if state[n] == "run" {
				run = append(run, n)
			}
		}
		if len(run) == 0 {
			break
		}
		cloudPause(x.ctx, time.Duration(ms)*restWait/900)
		calls := make([]gcpCall, len(run))
		for k, n := range run {
			calls[k] = gcpCall{id: "o" + strconv.Itoa(k), method: "GET", path: "/compute/v1/projects/" + x.project + "/global/operations/" + n}
		}
		r := x.viaBatch(calls)
		if r.fail {
			return nil, cloudFail("unreachable")
		}
		if r.status < 200 || r.status >= 300 {
			e := gcpWhy(r.status, r.j)
			if e == "rate-limited" {
				continue
			}
			return nil, cloudFail(e)
		}
		parts := gcpUnbatch(r.raw, r.ctype)
		for k, n := range run {
			p, ok := parts["o"+strconv.Itoa(k)]
			if !ok {
				p, ok = parts["#"+strconv.Itoa(k)]
			}
			if !ok || p.status < 200 || p.status >= 300 || !jsObjLike(p.j) {
				continue
			}
			if op := jObj(p.j); op["status"] == "DONE" {
				state[n] = "done"
				if len(jArr(jObj(op["error"])["errors"])) > 0 {
					state[n] = "bad"
				}
			}
		}
	}
	return state, nil
}

// gcpChange: rules added to one network's own set and others taken from
// it. A rule to be taken is named by what it let in when it was read: one
// changed in place since is not taken, and nothing is written (changed); one
// disabled since lets nothing in, and is gone. The ones added are written
// first, and waited for until Compute Engine has carried them out. One that
// ended in errors is not done (refused); ones still being carried out when
// the waiting stops leave what was to go where it is (changed).
func gcpChange(x *gcpX, set, kind string, add []json.RawMessage, remove []string) map[string]any {
	sm := gcpSetRe.FindStringSubmatch(set)
	if kind != "net" || sm == nil || sm[1] != x.project || len(add)+len(remove) < 1 || len(add) > 50 || len(remove) > 50 {
		return cloudFail("bad-request")
	}
	want := make([]map[string]any, len(add))
	for i, a := range add {
		if want[i] = gcpRule(a); want[i] == nil {
			return cloudFail("bad-rule")
		}
	}
	named := make([][]string, len(remove))
	for i, r := range remove {
		if named[i] = gcpRemoveRe.FindStringSubmatch(r); named[i] == nil {
			return cloudFail("bad-request")
		}
	}
	if f := x.buy(); f != nil {
		return f
	}
	cur, more, fail := gcpFirewalls(x)
	if fail != nil {
		return fail
	}
	net := &gcpNet{sm[1], sm[2], set}
	mine := map[int]bool{}
	for k, f := range cur {
		if gcpIngress(f) && !gcpTargeted(f) && gcpSameNet(net, f) {
			mine[k] = true
		}
	}
	didAdd, didRm := make([]string, len(want)), make([]string, len(remove))
	type hit struct {
		i, k int
		f    map[string]any
	}
	here := []hit{}
	for i, m := range named {
		k := -1
		for n, f := range cur {
			if f["id"] == m[1] {
				k = n
				break
			}
		}
		dup := false
		for _, h := range here {
			if h.k == k {
				dup = true
			}
		}
		// a rule disabled lets nothing in: as good as gone, whatever mark it
		// was read with
		if k < 0 || cur[k]["disabled"] == true || dup {
			// not found where the list was not read to its end: not known to
			// be gone
			if k < 0 && more {
				return cloudFail("refused")
			}
			didRm[i] = "gone"
			continue
		}
		if gcpMark(cur[k]) != m[2] {
			return cloudFail("changed")
		}
		// a rule of another set, or one the card shows but does not change
		if !mine[k] || !gcpEditable(cur[k]) {
			return cloudFail("bad-request")
		}
		here = append(here, hit{i, k, cur[k]})
	}
	// a rule taken away and the same let back in, in one request, is not a
	// change this makes
	for _, w := range want {
		for _, h := range here {
			if gcpLets(h.f, w) {
				return cloudFail("bad-request")
			}
		}
	}
	type fr struct {
		i int
		w map[string]any
	}
	fresh := []fr{}
	for i, w := range want {
		has := false
		for k, f := range cur {
			if mine[k] && gcpLets(f, w) {
				has = true
			}
		}
		for _, f := range fresh {
			if gcpLets(f.w, w) {
				has = true
			}
		}
		if has {
			didAdd[i] = "existed"
		} else {
			fresh = append(fresh, fr{i, w})
		}
	}
	base := "/compute/v1/projects/" + x.project + "/global/firewalls"
	// the operations a batch left running, waited for: what each became
	waited := func(run []string, slot []string, at []int, add bool) map[string]any {
		names := []string{}
		for _, n := range run {
			if n != "" {
				names = append(names, n)
			}
		}
		if len(names) == 0 {
			return nil
		}
		state, f := x.settle(names)
		if f != nil {
			return f
		}
		bad, left := false, false
		for n, i := range at {
			v := ""
			if run[n] != "" {
				v = state[run[n]]
			}
			if v == "bad" {
				slot[i] = ""
				bad = true
			} else if v == "run" {
				left = true
			}
		}
		if bad {
			return cloudFail("refused")
		}
		if left && add {
			return cloudFail("changed")
		}
		return nil
	}
	if len(fresh) > 0 {
		calls := make([]gcpCall, len(fresh))
		at := make([]int, len(fresh))
		for n, f := range fresh {
			path := base + "?requestId=" + gcpUUID()
			body := map[string]any{"name": "dash-" + hex.EncodeToString(gcpRand(8)), "network": "projects/" + x.project + "/global/networks/" + net.name}
			for k, v := range f.w {
				body[k] = v
			}
			calls[n] = gcpCall{id: "a" + strconv.Itoa(n), method: "POST", path: path, body: body}
			at[n] = f.i
		}
		done, run, f := x.batch(calls, false)
		for n, fx := range fresh {
			if done[n] != "" {
				didAdd[fx.i] = "added"
			}
		}
		if f != nil {
			return cloudFailed(f, didAdd, didRm)
		}
		// what is added is in force before anything goes
		if w := waited(run, didAdd, at, true); w != nil {
			return cloudFailed(w, didAdd, didRm)
		}
	}
	if len(here) > 0 {
		calls := make([]gcpCall, len(here))
		at := make([]int, len(here))
		for n, h := range here {
			calls[n] = gcpCall{id: "r" + strconv.Itoa(n), method: "DELETE", path: base + "/" + jStr(h.f["name"]) + "?requestId=" + gcpUUID()}
			at[n] = h.i
		}
		done, run, f := x.batch(calls, true)
		for n, h := range here {
			switch done[n] {
			case "gone":
				didRm[h.i] = "gone"
			case "done":
				didRm[h.i] = "removed"
			}
		}
		if f != nil {
			return cloudFailed(f, didAdd, didRm)
		}
		if w := waited(run, didRm, at, false); w != nil {
			return cloudFailed(w, didAdd, didRm)
		}
	}
	return cloudTally(didAdd, didRm, nil)
}

// ── one instance ──

// what detail reads of an instance from Cloud Monitoring: its key in
// series, the metric type, what each period is reduced to, the period in
// seconds, the rest of the filter
var gcpReads = []struct {
	key, typ, align string
	period          int
	more            string
}{
	{"cpu", "compute.googleapis.com/instance/cpu/utilization", "ALIGN_MEAN", 60, ""},
	{"mem", "agent.googleapis.com/memory/percent_used", "ALIGN_MEAN", 300, ` AND metric.labels.state = "used"`},
	{"net_in", "compute.googleapis.com/instance/network/received_bytes_count", "ALIGN_SUM", 300, ""},
	{"net_out", gcpSent, "ALIGN_SUM", 300, ""},
	{"disk_r", "compute.googleapis.com/instance/disk/read_bytes_count", "ALIGN_SUM", 300, ""},
	{"disk_w", "compute.googleapis.com/instance/disk/write_bytes_count", "ALIGN_SUM", 300, ""},
}

// gcpReading: a reading's number: an INT64 comes as a string, a DOUBLE as a
// number (NaN and the infinities as strings); ok false for none.
func gcpReading(v any) (float64, bool) {
	o := jObj(v)
	if iv := o["int64Value"]; iv != nil {
		return jsParseFloat(jsStringOf(iv))
	}
	return jNum(o["doubleValue"])
}

// gcpReadings: an instance's last 24 hours, an hour at a time. The periods
// asked for end on whole five minutes, so that each falls inside one hour,
// and an hour with no reading is null. The processor is a fraction of all
// its vCPUs together: in percent of the whole machine, at most 100. Memory
// is the Ops Agent's, left out where no agent reports it. Bytes are added up
// over the instance's series. Each measure is read page by page to its last
// while room leaves a request to make; a page Google throttles is asked
// once more, a little later. A measure not read whole is left out, error
// saying why of the first such.
func gcpReadings(x *gcpX, id string) (map[string]any, string) {
	now := x.now.UnixMilli()
	from := cloudFloorDiv(now, cloudHourMS)*cloudHourMS - 23*cloudHourMS
	to := cloudFloorDiv(now, 300000) * 300000
	type state struct {
		list      []any
		todo      bool
		page      string
		throttled bool
		fail      map[string]any
	}
	st := make([]*state, len(gcpReads))
	for k := range st {
		st[k] = &state{list: []any{}, todo: true}
	}
	room := func() int32 { return gcpDetailMax - atomic.LoadInt32(&x.sent) }
	ask := func(k int) {
		s, rd := st[k], gcpReads[k]
		u := gcpMonitoring + x.project + "/timeSeries?" + gcpQ([][2]string{
			{"filter", `metric.type = "` + rd.typ + `" AND resource.type = "gce_instance" AND resource.labels.instance_id = "` + id + `"` + rd.more},
			{"interval.startTime", cloudISOs(from / 1000)}, {"interval.endTime", cloudISOs(to / 1000)}, {"aggregation.alignmentPeriod", strconv.Itoa(rd.period) + "s"},
			{"aggregation.perSeriesAligner", rd.align}, {"view", "FULL"}, {"pageToken", s.page},
		})
		d, f := x.api("GET", u, nil, false)
		if f != nil {
			if f["error"] == "rate-limited" && !s.throttled {
				s.throttled = true
			} else {
				s.fail = f
			}
			return
		}
		s.throttled = false
		o := jObj(d)
		s.list = append(s.list, jArr(o["timeSeries"])...)
		next, _ := o["nextPageToken"].(string)
		// a token too long to send is not followed: the measure is not read
		// whole
		switch {
		case len(next) > 4096:
			s.fail = cloudFail("refused")
		case next != "":
			s.page = next
		default:
			s.todo = false
		}
	}
	for {
		want := []int{}
		for k, s := range st {
			if s.todo && s.fail == nil {
				want = append(want, k)
			}
		}
		if len(want) == 0 || room() <= 0 {
			break
		}
		for _, k := range want {
			if st[k].throttled {
				cloudPause(x.ctx, restWait)
				break
			}
		}
		var wg sync.WaitGroup
		for _, k := range want {
			if room() > 0 {
				atomic.AddInt32(&x.sent, 1)
				wg.Add(1)
				go func(k int) { defer wg.Done(); ask(k) }(k)
			}
		}
		wg.Wait()
	}
	series := map[string]any{"from": from / 1000, "step": 3600}
	e, read := "", 0
	f, t := float64(from), float64(to)
	for k, w := range st {
		rd := gcpReads[k]
		if w.fail != nil || w.todo {
			if e == "" {
				switch {
				case w.fail != nil:
					e, _ = w.fail["error"].(string)
				case w.throttled:
					e = "rate-limited"
				default:
					e = "refused"
				}
			}
			continue
		}
		if rd.key == "mem" && len(w.list) == 0 {
			continue
		}
		sum, top := make([]any, 24), make([]any, 24)
		n := make([]float64, 24)
		for _, sv := range w.list {
			for _, pv := range jArr(jObj(sv)["points"]) {
				p := jObj(pv)
				end, eok := cloudParseMS(jObj(p["interval"])["endTime"])
				v, vok := gcpReading(p["value"])
				at := math.Floor((end - 1 - f) / cloudHourMS)
				if !eok || !(end > f && end <= t && at >= 0 && at < 24) || !vok {
					continue
				}
				if rd.align == "ALIGN_SUM" {
					v = math.Max(0, v)
				}
				prev, _ := sum[int(at)].(float64)
				sum[int(at)] = prev + v
				n[int(at)]++
				if b, ok := top[int(at)].(float64); !ok || v > b {
					top[int(at)] = v
				}
			}
		}
		read++
		pct := func(v float64) float64 { return cloudR1(math.Min(100, math.Max(0, v))) }
		switch rd.key {
		case "cpu":
			c, m := make([]any, 24), make([]any, 24)
			for h := range sum {
				if v, ok := sum[h].(float64); ok {
					c[h] = pct(v / n[h] * 100)
				}
				if v, ok := top[h].(float64); ok {
					m[h] = pct(v * 100)
				}
			}
			series["cpu"], series["cpu_max"] = c, m
		case "mem":
			m := make([]any, 24)
			for h := range sum {
				if v, ok := sum[h].(float64); ok {
					m[h] = pct(v / n[h])
				}
			}
			series["mem"] = m
		default:
			b := make([]any, 24)
			for h := range sum {
				if v, ok := sum[h].(float64); ok {
					b[h] = jsRound(v)
				}
			}
			series[rd.key] = b
		}
	}
	if read == 0 && e != "" {
		return map[string]any{}, e
	}
	return series, e
}

// gcpAbout: what Compute Engine says of an instance, as the card shows it:
// the first licence of its boot disk and that disk's architecture, a
// hostname of its own, its networks (with a subnetwork named otherwise), its
// disks, its network tags and labels, and whether it is protected from
// deletion.
func gcpAbout(o map[string]any, raw []byte, disks []any) map[string]any {
	info := map[string]any{}
	var boot map[string]any
	for _, d := range disks {
		if jObj(d)["boot"] == true {
			boot = jObj(d)
			break
		}
	}
	if boot != nil {
		for _, l := range jArr(boot["licenses"]) {
			if s := gcpLast(l); gcpNameRe.MatchString(s) {
				info["os"] = s
				break
			}
		}
		if a, ok := boot["architecture"].(string); ok && gcpArchRe.MatchString(a) && a != "ARCHITECTURE_UNSPECIFIED" {
			info["arch"] = strings.ToLower(a)
		}
	}
	if host := jText(o["hostname"], 253); host != "" && o["name"] != host {
		info["host"] = host
	}
	nets := []string{}
	for _, v := range jArr(o["networkInterfaces"]) {
		n := jObj(v)
		net := ""
		if jsObjLike(v) {
			net = gcpLast(n["network"])
		}
		sub := ""
		if net != "" {
			sub = gcpLast(n["subnetwork"])
		}
		if !gcpNameRe.MatchString(net) {
			continue
		}
		s := net
		if gcpNameRe.MatchString(sub) && sub != net {
			s = net + " / " + sub
		}
		cloudKeep(&nets, s)
	}
	if len(nets) > 0 {
		info["net"] = strings.Join(nets, ", ")
	}
	ds := []any{}
	for _, v := range disks {
		if len(ds) >= 128 {
			break
		}
		d := jObj(v)
		name := jText(d["deviceName"], 64)
		if name == "" {
			name = cloudCut(gcpLast(d["source"]), 64)
		}
		var gb any
		if s := jsS(d, "diskSizeGb"); gcpGBRe.MatchString(s) {
			gb, _ = strconv.ParseFloat(s, 64)
		}
		// PERSISTENT, or SCRATCH (a Local SSD); none said is PERSISTENT
		kind := "PERSISTENT"
		if t, ok := d["type"].(string); ok && gcpDiskTypeRe.MatchString(t) {
			kind = t
		}
		ds = append(ds, map[string]any{"name": name, "gb": gb, "kind": strings.ToLower(kind), "boot": d["boot"] == true})
	}
	info["disks"] = ds
	tags := []string{}
	for _, s := range jArr(jObj(o["tags"])["items"]) {
		if t := jText(s, 64); t != "" {
			tags = append(tags, t)
		}
	}
	if labels, ok := o["labels"].(map[string]any); ok {
		for _, k := range jsKeysOf(raw, "labels") {
			key, v := cloudCut(k, 64), jText(labels[k], 64)
			if key != "" {
				if v != "" {
					tags = append(tags, key+"="+v)
				} else {
					tags = append(tags, key)
				}
			}
		}
	}
	if len(tags) > 128 {
		tags = tags[:128]
	}
	info["tags"] = tags
	info["protect"] = o["deletionProtection"] == true
	return info
}

// gcpGone: instances.get refused: no such instance (404) is gone, the rest
// as gcpWhy.
func gcpGone(status int, j any) string {
	if status == 404 {
		return "gone"
	}
	return gcpWhy(status, j)
}

// gcpActions: what may be asked of an instance now: one stopped
// (TERMINATED) started, one running stopped or reset; none while it is
// changing, nor while it is suspended. One with a Local SSD is not stopped
// from here: Compute Engine stops it only when told whether to keep that
// disk's data, which this does not decide.
func gcpActions(state string, disks []any) []string {
	switch state {
	case "running":
		for _, d := range disks {
			if jObj(d)["type"] == "SCRATCH" {
				return []string{"reset"}
			}
		}
		return []string{"stop", "reset"}
	case "terminated":
		return []string{"start"}
	}
	return []string{}
}

// gcpGet: instances.get, with its text (for the order of its labels).
func (x *gcpX) gcpGet(at string) (map[string]any, []byte, map[string]any) {
	r, f := x.calmRaw(at, gcpGone)
	if f != nil {
		return nil, nil, f
	}
	o := jObj(r.j)
	if o == nil {
		o = map[string]any{}
	}
	return o, []byte(r.raw), nil
}

// gcpDetail: one instance, opened on its card (ref: its zone, name and id,
// as the summary gave it). Its readings are its own, by its id, so that one
// of the same name before it is not counted.
func gcpDetail(x *gcpX, ref string) map[string]any {
	m := gcpVM(ref)
	if m == nil {
		return cloudFail("bad-request")
	}
	if f := x.buy(); f != nil {
		return f
	}
	o, raw, f := x.gcpGet(gcpCompute + x.project + "/zones/" + m[1] + "/instances/" + m[2])
	if f != nil {
		return f
	}
	if o["id"] != m[3] {
		return cloudFail("gone")
	}
	state := strings.ToLower(jText(o["status"], 20))
	disks := []any{}
	for _, d := range jArr(o["disks"]) {
		if jsObjLike(d) {
			disks = append(disks, d)
		}
	}
	name := jText(o["name"], 80)
	if name == "" {
		name = m[2]
	}
	out := map[string]any{"ok": true, "captured_at": x.now.Unix(), "ref": ref, "name": name, "state": state, "actions": gcpActions(state, disks), "info": gcpAbout(o, raw, disks)}
	series, e := gcpReadings(x, m[3])
	out["series"] = series
	if e != "" {
		out["series_error"] = e
	}
	return out
}

// gcpPowerWhy: a start, stop or reset refused: no such instance (gone), one
// its state does not allow now (conflict), else as gcpWhy.
func gcpPowerWhy(status int, j any) string {
	if status == 404 {
		return "gone"
	}
	e := jObj(jObj(j)["error"])
	for _, l := range [][]any{jArr(e["errors"]), jArr(e["details"])} {
		for _, v := range l {
			if r, ok := jObj(v)["reason"].(string); ok && gcpNotNowRe.MatchString(r) {
				return "conflict"
			}
		}
	}
	if status == 409 || e["status"] == "FAILED_PRECONDITION" || e["status"] == "ABORTED" {
		return "conflict"
	}
	return gcpWhy(status, j)
}

// gcpPower: an instance started, stopped or reset (ref as for detail), done
// once Compute Engine accepts it, the operation it answers with not waited
// for. It is read first: its name held by another instance since (another
// id) is gone, and nothing is asked of that one. An operation that has
// already ended in errors is a refusal of the kind they name. A second try
// after a throttle carries the same requestId.
func gcpPower(x *gcpX, ref, action string) map[string]any {
	m, verb := gcpVM(ref), gcpVerbs[action]
	if m == nil || verb == "" {
		return cloudFail("bad-request")
	}
	if f := x.buy(); f != nil {
		return f
	}
	at := gcpCompute + x.project + "/zones/" + m[1] + "/instances/" + m[2]
	g, f := x.calm("GET", at, gcpGone)
	if f != nil {
		return f
	}
	if jObj(g)["id"] != m[3] {
		return cloudFail("gone")
	}
	d, f := x.calm("POST", at+"/"+verb+"?requestId="+gcpUUID(), gcpPowerWhy)
	if f != nil {
		return f
	}
	op := jObj(d)
	if l, ok := jObj(op["error"])["errors"].([]any); ok && len(l) > 0 {
		codes := []string{}
		for _, e := range l {
			c, _ := jObj(e)["code"].(string)
			codes = append(codes, c)
		}
		if cloudHas(codes, "RESOURCE_NOT_FOUND") {
			return cloudFail("gone")
		}
		for _, c := range codes {
			if gcpNotNowRe.MatchString(c) {
				return cloudFail("conflict")
			}
		}
		return cloudFail("refused")
	}
	switch jsS(op, "status") {
	case "PENDING", "RUNNING", "DONE":
		return map[string]any{"ok": true, "state": ""}
	}
	return cloudFail("refused")
}
