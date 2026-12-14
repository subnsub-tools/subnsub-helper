package main

/* ── Oracle Cloud Infrastructure, asked with a key kept here (cloud.go) ──

   What functions/_lib/oci.js did on the site's server until 2026-12-13, done
   here instead, answering in the same shapes so the Dashboard's Oracle Cloud
   and Firewalls cards draw it as they did (user 2026-11-29 for the cards;
   2026-12-13 for where it runs: every request is made by the helper).

   Each request is signed with the key's private half (HTTP signatures,
   RSA-SHA256, as Oracle's SDKs sign) and sent to
   <service>.<region>.oraclecloud.com or <service>.<region>.oci.oraclecloud.com
   alone, the region checked for its shape first; never across a redirect.

   What is read, for the region the key names:
     summary   the month so far (UTC), a day at a time, grouped by SKU, from
               the Usage API: outbound data transfer (every SKU named so; Oracle
               charges none for the first 10 TB of a month) and what the month
               comes to, in the account's currency; the instances (Search in
               every compartment, then ListInstances for the compartments it
               named; the root compartment alone when Search is not allowed);
               the tenancy's name.
     firewall  each instance's VNICs, their subnets' security lists and their
               network security groups, with the ingress rules of each.
     detail    one instance, named by its OCID: the instance, its image, its
               boot volume and the backup policy on it, and its last 24 hours
               as the Compute Instance Monitoring plugin reported them.
   What is changed: one ingress rule added to, or taken from, one security
   list (read again first and written with its etag, so a list changed in
   between is not overwritten) or one network security group; and an
   instance started, stopped, restarted or powered off (InstanceAction).

   A rule's ref is computed here as oci.js computed it (the same text hashed
   the same way), so a ref the card kept from before still names its rule. */

import (
	"bytes"
	"context"
	"crypto"
	"crypto/md5"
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
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	ociInstancesMax = 24
	ociAtOnce       = 4
	ociFreeGB       = 10240
	ociKeysMax      = 6
	ociDetailCalls  = 13
	ociNSGBatch     = 25
)

var (
	ociTenancyRe  = regexp.MustCompile(`^ocid1\.tenancy\.oc1\.\.[a-z0-9]{20,100}$`)
	ociUserRe     = regexp.MustCompile(`^ocid1\.user\.oc1\.\.[a-z0-9]{20,100}$`)
	ociFPRe       = regexp.MustCompile(`^(?:[0-9a-f]{2}:){15}[0-9a-f]{2}$`)
	ociRegionRe   = regexp.MustCompile(`^[a-z]{2}-[a-z]+-\d$`)
	ociOCIDRe     = regexp.MustCompile(`^ocid1\.[a-z]+\.oc1\.[a-z0-9-]*\.[a-z0-9]{20,100}$`)
	ociInstanceRe = regexp.MustCompile(`^ocid1\.instance\.oc1\.[a-z0-9-]{1,40}\.[a-z0-9]{20,100}$`)
	ociADRe       = regexp.MustCompile(`^[A-Za-z0-9]{1,20}:[A-Za-z0-9-]{1,60}$`)
	ociSrcRe      = regexp.MustCompile(`(?i)^(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}$|^[0-9a-f:]+/\d{1,3}$`)
	ociSeclistRef = regexp.MustCompile(`^h:([0-9a-f]{18})$`)
	ociNSGRef     = regexp.MustCompile(`^id:([\w.-]{1,80})~([0-9a-f]{18})$`)
	ociMailRe     = regexp.MustCompile(`[^\s@]+@[^\s@]+\.[^\s@]+`)
	ociADPrefix   = regexp.MustCompile(`^[A-Za-z0-9]+:`)
)

// ociURL is where a request for host goes; the tests point it elsewhere.
var ociURL = func(host, pathQuery string) string { return "https://" + host + pathQuery }

func init() {
	cloudProviders["oci"] = &cloudProvider{
		Name:   "Oracle Cloud",
		Max:    ociKeysMax,
		Check:  ociCheck,
		Public: []string{"tenancy", "user", "fingerprint", "region"},
		Read:   ociRead,
		Change: func(ctx context.Context, k cloudKey, c cloudChange) map[string]any {
			s := ociSignerOf(k)
			if s == nil {
				return cloudFail("bad-key-file")
			}
			if c.Svc != "" || c.Region != "" {
				return cloudFail("bad-request")
			}
			return ociChange(ctx, s, c.Set, c.Kind, c.Add, c.Remove)
		},
		Power: func(ctx context.Context, k cloudKey, q cloudQuery) map[string]any {
			s := ociSignerOf(k)
			if s == nil {
				return cloudFail("bad-key-file")
			}
			if q.Svc != "" || q.Region != "" {
				return cloudFail("bad-request")
			}
			return ociPower(ctx, s, q.Ref, q.Action)
		},
	}
}

// ociCheck: the four names an API key's configuration holds and the key's
// private half, unencrypted, whose fingerprint is the one named.
func ociCheck(f map[string]string) (map[string]string, string, string) {
	t := func(k string) string { return strings.TrimSpace(f[k]) }
	c := map[string]string{"tenancy": t("tenancy"), "user": t("user"), "fingerprint": strings.ToLower(t("fingerprint")), "region": t("region"), "key": t("key")}
	if !ociTenancyRe.MatchString(c["tenancy"]) || !ociUserRe.MatchString(c["user"]) || !ociFPRe.MatchString(c["fingerprint"]) || !ociRegionRe.MatchString(c["region"]) {
		return nil, "", "bad-token-shape"
	}
	key := ociParseKey(c["key"])
	if key == nil {
		return nil, "", "bad-key-file"
	}
	if ociFingerprint(&key.PublicKey) != c["fingerprint"] {
		return nil, "", "bad-fingerprint"
	}
	return c, c["tenancy"] + "/" + c["user"] + "@" + c["region"], ""
}

// ociParseKey: an RSA private key in PEM, PKCS#8 or PKCS#1, without a
// passphrase; nil when it is not one.
func ociParseKey(s string) *rsa.PrivateKey {
	if len(s) > 8000 {
		return nil
	}
	b, _ := pem.Decode([]byte(s))
	if b == nil || x509.IsEncryptedPEMBlock(b) || strings.Contains(s, "ENCRYPTED") {
		return nil
	}
	switch b.Type {
	case "PRIVATE KEY":
		k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
		if err != nil {
			return nil
		}
		rk, _ := k.(*rsa.PrivateKey)
		return rk
	case "RSA PRIVATE KEY":
		k, err := x509.ParsePKCS1PrivateKey(b.Bytes)
		if err != nil {
			return nil
		}
		return k
	}
	return nil
}

// ociFingerprint: MD5 over the public key's DER, as Oracle Cloud shows it.
func ociFingerprint(pub *rsa.PublicKey) string {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return ""
	}
	sum := md5.Sum(der)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = hex.EncodeToString([]byte{b})
	}
	return strings.Join(parts, ":")
}

// ── one signed call ──

type ociSigner struct {
	region string
	keyID  string
	key    *rsa.PrivateKey
	// n: the requests made with the key, so a detail keeps to its number.
	n int32
	// wait: how a busy provider is waited for; the tests make it nothing.
	wait func(time.Duration)
}

type ociFail struct {
	Error  string
	Status int
}

type ociRes struct {
	Data any
	ETag string
	Next string
	Fail *ociFail
}

func ociSignerOf(k cloudKey) *ociSigner {
	key := ociParseKey(k.F["key"])
	if key == nil {
		return nil
	}
	return &ociSigner{region: k.F["region"], keyID: k.F["tenancy"] + "/" + k.F["user"] + "/" + k.F["fingerprint"], key: key, wait: func(d time.Duration) { time.Sleep(d) }}
}

// ociHost: Compute (iaas) and Monitoring (telemetry) answer on
// <service>.<region>.oraclecloud.com, the rest on
// <service>.<region>.oci.oraclecloud.com.
func ociHost(service, region string) string {
	if service == "iaas" || service == "telemetry" {
		return service + "." + region + ".oraclecloud.com"
	}
	return service + "." + region + ".oci.oraclecloud.com"
}

// call is one request. body: nil for a GET, a string as it is, anything else
// as JSON; a POST or PUT with nothing sends an empty body, signed as one.
func (s *ociSigner) call(ctx context.Context, method, service, pathQuery string, body any, extra map[string]string) ociRes {
	atomic.AddInt32(&s.n, 1)
	if service == "telemetry" && !cloudFreeTake("oci", 1) {
		return ociRes{Fail: &ociFail{Error: "free-used"}}
	}
	if !ociRegionRe.MatchString(s.region) {
		return ociRes{Fail: &ociFail{Error: "bad-request"}}
	}
	host := ociHost(service, s.region)
	var payload []byte
	hasBody := method == http.MethodPost || method == http.MethodPut
	if hasBody {
		switch b := body.(type) {
		case string:
			payload = []byte(b)
		case nil:
			payload = []byte("{}")
		default:
			var err error
			if payload, err = ociJSON(b); err != nil {
				return ociRes{Fail: &ociFail{Error: "bad-request"}}
			}
		}
	}
	var rd io.Reader
	if hasBody {
		rd = bytes.NewReader(payload)
	}
	req, err := http.NewRequestWithContext(ctx, method, ociURL(host, pathQuery), rd)
	if err != nil {
		return ociRes{Fail: &ociFail{Error: "bad-request"}}
	}
	req.Host = host
	date := time.Now().UTC().Format(http.TimeFormat)
	req.Header.Set("x-date", date)
	req.Header.Set("accept", "application/json")
	names := []string{"(request-target)", "x-date", "host"}
	vals := map[string]string{"(request-target)": strings.ToLower(method) + " " + pathQuery, "x-date": date, "host": host}
	if hasBody {
		sum := sha256.Sum256(payload)
		vals["x-content-sha256"] = base64.StdEncoding.EncodeToString(sum[:])
		vals["content-type"] = "application/json"
		vals["content-length"] = strconv.Itoa(len(payload))
		names = append(names, "x-content-sha256", "content-type", "content-length")
		req.Header.Set("x-content-sha256", vals["x-content-sha256"])
		req.Header.Set("content-type", "application/json")
		req.ContentLength = int64(len(payload))
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	lines := make([]string, len(names))
	for i, n := range names {
		lines[i] = n + ": " + vals[n]
	}
	digest := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	sig, err := rsa.SignPKCS1v15(nil, s.key, crypto.SHA256, digest[:])
	if err != nil {
		return ociRes{Fail: &ociFail{Error: "bad-key-file"}}
	}
	req.Header.Set("authorization", `Signature version="1",keyId="`+s.keyID+`",algorithm="rsa-sha256",headers="`+strings.Join(names, " ")+`",signature="`+base64.StdEncoding.EncodeToString(sig)+`"`)
	res, err := cloudHTTP.Do(req)
	if err != nil {
		return ociRes{Fail: &ociFail{Error: "unreachable"}}
	}
	defer res.Body.Close()
	raw, rerr := io.ReadAll(io.LimitReader(res.Body, 8<<20))
	var j any
	whole := rerr == nil
	if len(raw) > 0 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if dec.Decode(&j) != nil {
			j, whole = nil, false
		}
	}
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		// an answer cut short or not JSON is no answer: a change must never
		// take it for an empty list and write over what is there
		if !whole {
			return ociRes{Fail: &ociFail{Error: "unreachable"}}
		}
		return ociRes{Data: j, ETag: res.Header.Get("etag"), Next: res.Header.Get("opc-next-page")}
	}
	code := ociStr(ociObj(j)["code"])
	e := "refused"
	switch {
	case res.StatusCode == 429 || strings.Contains(code, "TooManyRequests"):
		e = "rate-limited"
	case res.StatusCode == 401 || strings.Contains(code, "NotAuthenticated") || strings.Contains(code, "InvalidSignature"):
		e = "bad-key"
	case res.StatusCode == 412 || strings.Contains(code, "PreconditionFailed"):
		e = "changed"
	case res.StatusCode == 404 || res.StatusCode == 403 || strings.Contains(code, "NotAuthorized"):
		e = "no-access"
	case res.StatusCode == 409:
		e = "conflict"
	}
	return ociRes{Fail: &ociFail{Error: e, Status: res.StatusCode}}
}

// calm asks once more, a moment later, when Oracle says it is too busy.
func (s *ociSigner) calm(ctx context.Context, method, service, pathQuery string, body any, extra map[string]string) ociRes {
	r := s.call(ctx, method, service, pathQuery, body, extra)
	if r.Fail == nil || r.Fail.Error != "rate-limited" {
		return r
	}
	s.wait(800 * time.Millisecond)
	return s.call(ctx, method, service, pathQuery, body, extra)
}

// ociQ is a query string of name and value pairs, those with no value left out.
func ociQ(kv ...string) string {
	var parts []string
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == "" {
			continue
		}
		parts = append(parts, url.QueryEscape(kv[i])+"="+url.QueryEscape(kv[i+1]))
	}
	return strings.Join(parts, "&")
}

// pages is every page of a list, at most max; more: a page was left unread.
func (s *ociSigner) pages(ctx context.Context, path string, max int, kv ...string) (list []any, more bool, fail *ociFail) {
	page := ""
	for i := 0; i < max; i++ {
		args := append([]string{"limit", "100"}, kv...)
		args = append(args, "page", page)
		r := s.calm(ctx, http.MethodGet, "iaas", path+"?"+ociQ(args...), nil, nil)
		if r.Fail != nil {
			return nil, false, r.Fail
		}
		list = append(list, ociArr(r.Data)...)
		page = r.Next
		if page == "" {
			break
		}
	}
	return list, page != "", nil
}

// ociEach runs fn over items, n at a time.
func ociEach(n, count int, fn func(i int)) {
	var wg sync.WaitGroup
	next := int32(-1)
	if n > count {
		n = count
	}
	for w := 0; w < n; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				i := int(atomic.AddInt32(&next, 1))
				if i >= count {
					return
				}
				fn(i)
			}
		}()
	}
	wg.Wait()
}

// ── what a provider's JSON is read as ──

func ociObj(v any) map[string]any {
	m, _ := v.(map[string]any)
	if m == nil {
		return map[string]any{}
	}
	return m
}
func ociArr(v any) []any  { a, _ := v.([]any); return a }
func ociStr(v any) string { s, _ := v.(string); return s }

// ociOCID: v when it is an OCID, else "".
func ociOCID(v any) string {
	s := ociStr(v)
	if ociOCIDRe.MatchString(s) {
		return s
	}
	return ""
}

// ociJSON is JSON as the site wrote it: no HTML escapes.
func ociJSON(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(b.Bytes(), "\n"), nil
}

func ociRound(v float64, places int) float64 {
	p := math.Pow(10, float64(places))
	return jsRound(v*p) / p
}

// ── reading ──

func ociRead(ctx context.Context, k cloudKey, q cloudQuery) any {
	s := ociSignerOf(k)
	if s == nil {
		return cloudFail("bad-key-file")
	}
	now := time.Now()
	switch q.Op {
	case "summary":
		return ociSummary(ctx, s, now)
	case "firewall":
		return ociFirewall(ctx, s, now)
	case "detail":
		return ociDetail(ctx, s, q.Ref, now)
	}
	return cloudFail("bad-request")
}

func ociFailOut(f *ociFail) map[string]any { return cloudFail(f.Error) }

type ociInstance struct {
	ID, Compartment, Name, State, Shape, AD string
	OCPUs, Mem                              float64
	Created                                 int64
}

func (i ociInstance) out() map[string]any {
	return map[string]any{"id": i.ID, "ref": i.ID, "compartment": i.Compartment, "name": i.Name, "state": i.State, "shape": i.Shape, "ocpus": i.OCPUs, "mem": i.Mem, "ad": i.AD, "created": i.Created}
}

// tenancyName: the tenancy's name and home region, for a label.
func (s *ociSigner) tenancyName(ctx context.Context, tenancy string) map[string]any {
	r := s.calm(ctx, http.MethodGet, "identity", "/20160918/tenancies/"+url.PathEscape(tenancy), nil, nil)
	if r.Fail != nil {
		return nil
	}
	d := ociObj(r.Data)
	name := cloudText(d["name"], 80)
	if name == "" {
		return nil
	}
	return map[string]any{"name": name, "home": cloudText(d["homeRegionKey"], 8)}
}

// instances: the region's instances, at most ociInstancesMax of them.
func (s *ociSigner) instances(ctx context.Context, tenancy string) (list []ociInstance, count int, more bool, fail *ociFail) {
	comps := []string{}
	seen := map[string]bool{}
	sr := s.calm(ctx, http.MethodPost, "query", "/20180409/resources?limit=100", map[string]any{"type": "Structured", "query": "query instance resources"}, nil)
	if sr.Fail == nil {
		for _, it := range ociArr(ociObj(sr.Data)["items"]) {
			o := ociObj(it)
			c := ociOCID(o["compartmentId"])
			if c != "" && ociStr(o["lifecycleState"]) != "TERMINATED" && !seen[c] {
				seen[c] = true
				comps = append(comps, c)
			}
		}
	}
	if len(comps) == 0 || sr.Fail != nil {
		if !seen[tenancy] {
			comps = append(comps, tenancy)
		}
	}
	more = len(comps) > 8 || sr.Next != ""
	if len(comps) > 8 {
		comps = comps[:8]
	}
	for _, comp := range comps {
		got, m, f := s.pages(ctx, "/20160918/instances", 3, "compartmentId", comp)
		if f != nil {
			if comp == tenancy && len(comps) == 1 {
				return nil, 0, false, f
			}
			continue
		}
		if m {
			more = true
		}
		for _, x := range got {
			i := ociObj(x)
			id := ociStr(i["id"])
			st := ociStr(i["lifecycleState"])
			if !ociOCIDRe.MatchString(id) || st == "TERMINATED" || st == "TERMINATING" {
				continue
			}
			sc := ociObj(i["shapeConfig"])
			name := cloudText(i["displayName"], 80)
			if name == "" {
				name = id[len(id)-8:]
			}
			var created int64
			if t, err := time.Parse(time.RFC3339Nano, ociStr(i["timeCreated"])); err == nil {
				created = t.Unix()
			}
			ad := ociADPrefix.ReplaceAllString(cloudText(i["availabilityDomain"], 40), "")
			list = append(list, ociInstance{ID: id, Compartment: comp, Name: name, State: cloudText(st, 20), Shape: cloudText(i["shape"], 40), OCPUs: cloudNum(sc["ocpus"]), Mem: cloudNum(sc["memoryInGBs"]), AD: ad, Created: created})
		}
	}
	count = len(list)
	if len(list) > ociInstancesMax {
		list = list[:ociInstancesMax]
		more = true
	}
	return list, count, more, nil
}

// usage: the month so far, a day at a time: outbound transfer (GB) and cost.
func (s *ociSigner) usage(ctx context.Context, tenancy string, now time.Time) (map[string]any, *ociFail) {
	u := now.UTC()
	y, m := u.Year(), u.Month()
	start := time.Date(y, m, 1, 0, 0, 0, 0, time.UTC)
	days := int(math.Round(time.Date(y, m+1, 1, 0, 0, 0, 0, time.UTC).Sub(start).Hours() / 24))
	end := time.Date(y, m, u.Day()+1, 0, 0, 0, 0, time.UTC)
	iso := func(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }
	ask := func(queryType string) ([]any, *ociFail) {
		var items []any
		page := ""
		for i := 0; i < 8; i++ {
			path := "/20200107/usage"
			if page != "" {
				path += "?page=" + url.QueryEscape(page)
			}
			r := s.calm(ctx, http.MethodPost, "usageapi", path, map[string]any{
				"tenantId": tenancy, "timeUsageStarted": iso(start), "timeUsageEnded": iso(end), "granularity": "DAILY", "queryType": queryType, "groupBy": []string{"skuName"},
			}, nil)
			if r.Fail != nil {
				return nil, r.Fail
			}
			items = append(items, ociArr(ociObj(r.Data)["items"])...)
			page = r.Next
			if page == "" {
				break
			}
		}
		return items, nil
	}
	var ui, ci []any
	var uf, cf *ociFail
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); ui, uf = ask("USAGE") }()
	go func() { defer wg.Done(); ci, cf = ask("COST") }()
	wg.Wait()
	if uf != nil {
		return nil, uf
	}
	daily := make([]float64, days)
	gb := 0.0
	for _, x := range ui {
		it := ociObj(x)
		sku := strings.ToLower(ociStr(it["skuName"]))
		if !strings.Contains(sku, "outbound") || !strings.Contains(sku, "transfer") {
			continue
		}
		v := cloudNum(it["computedQuantity"])
		t, err := time.Parse(time.RFC3339Nano, ociStr(it["timeUsageStarted"]))
		if err != nil || !(v > 0) {
			continue
		}
		at := int(math.Floor(t.Sub(start).Hours() / 24))
		if at < 0 || at >= days {
			continue
		}
		gb += v
		daily[at] += v
	}
	var cost any
	if cf == nil {
		sum, cur := 0.0, ""
		by := map[string]float64{}
		for _, x := range ci {
			it := ociObj(x)
			if cur == "" {
				if c, ok := it["currency"].(string); ok {
					cur = cloudText(c, 8)
				}
			}
			v := cloudNum(it["computedAmount"])
			if v == 0 {
				continue
			}
			sum += v
			k := cloudText(it["skuName"], 80)
			if k == "" {
				k = "—"
			}
			by[k] += v
		}
		names := make([]string, 0, len(by))
		for k := range by {
			names = append(names, k)
		}
		sort.SliceStable(names, func(a, b int) bool { return by[names[a]] > by[names[b]] })
		if len(names) > 6 {
			names = names[:6]
		}
		top := make([]map[string]any, 0, len(names))
		for _, k := range names {
			top = append(top, map[string]any{"name": k, "amount": ociRound(by[k], 2)})
		}
		cost = map[string]any{"amount": ociRound(sum, 2), "currency": cur, "top": top}
	}
	for i := range daily {
		daily[i] = ociRound(daily[i], 3)
	}
	return map[string]any{"year": y, "month": int(m), "gb": ociRound(gb, 3), "daily": daily, "cost": cost}, nil
}

func ociSummary(ctx context.Context, s *ociSigner, now time.Time) any {
	tenancy := strings.SplitN(s.keyID, "/", 2)[0]
	var u map[string]any
	var uf, inf *ociFail
	var ins []ociInstance
	var count int
	var ten map[string]any
	var wg sync.WaitGroup
	wg.Add(3)
	go func() { defer wg.Done(); u, uf = s.usage(ctx, tenancy, now) }()
	go func() { defer wg.Done(); ins, count, _, inf = s.instances(ctx, tenancy) }()
	go func() { defer wg.Done(); ten = s.tenancyName(ctx, tenancy) }()
	wg.Wait()
	if uf != nil {
		return ociFailOut(uf)
	}
	list := make([]map[string]any, 0, len(ins))
	for _, i := range ins {
		list = append(list, i.out())
	}
	insErr := ""
	if inf != nil {
		insErr = inf.Error
		count = 0
	}
	var tv any
	if ten != nil {
		tv = ten
	}
	return map[string]any{
		"ok": true, "region": s.region, "captured_at": now.Unix(), "year": u["year"], "month": u["month"],
		"tenancy": tv, "free_gb": ociFreeGB, "gb": u["gb"], "daily": u["daily"], "cost": u["cost"],
		"instances": list, "count": count, "instances_error": insErr,
	}
}

// ── rules ──

var ociProto = map[string]string{"6": "tcp", "17": "udp", "1": "icmp", "58": "icmp6", "all": "all"}
var ociProtoNum = map[string]string{"tcp": "6", "udp": "17", "icmp": "1", "icmp6": "58", "all": "all"}

// ociCanon is a rule as it is compared: its fields in one order, what OCI
// adds of its own (ids, times) left out, every object's names in order, as
// oci.js wrote it with JSON.stringify. withNote false: what it lets in,
// whatever its note says.
func ociCanon(r map[string]any, withNote bool) string {
	var b strings.Builder
	b.WriteByte('{')
	first := true
	for _, k := range []string{"protocol", "source", "sourceType", "isStateless", "tcpOptions", "udpOptions", "icmpOptions", "description"} {
		if k == "description" && !withNote {
			continue
		}
		v, ok := r[k]
		if !ok || v == nil {
			continue
		}
		if !first {
			b.WriteByte(',')
		}
		first = false
		jsString(&b, k)
		b.WriteByte(':')
		jsValue(&b, v)
	}
	b.WriteByte('}')
	return b.String()
}

// jsValue writes v as oci.js's pick and JSON.stringify did: an object's
// names sorted, a name with no value (null) left out; a list as an object
// of its positions.
func jsValue(b *strings.Builder, v any) {
	switch x := v.(type) {
	case map[string]any:
		names := make([]string, 0, len(x))
		for k, val := range x {
			if val != nil {
				names = append(names, k)
			}
		}
		sort.Strings(names)
		b.WriteByte('{')
		for i, k := range names {
			if i > 0 {
				b.WriteByte(',')
			}
			jsString(b, k)
			b.WriteByte(':')
			jsValue(b, x[k])
		}
		b.WriteByte('}')
	case []any:
		m := map[string]any{}
		for i, e := range x {
			m[strconv.Itoa(i)] = e
		}
		jsValue(b, m)
	case string:
		jsString(b, x)
	case bool:
		if x {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case json.Number:
		if f, err := x.Float64(); err == nil {
			b.WriteString(jsNum(f))
		} else {
			b.WriteString(string(x))
		}
	case float64:
		b.WriteString(jsNum(x))
	case int:
		b.WriteString(strconv.Itoa(x))
	default:
		b.WriteString("null")
	}
}

func jsNum(f float64) string {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "null"
	}
	if f == math.Trunc(f) && math.Abs(f) < 1e21 {
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

// jsString writes s as JSON.stringify does: quotes, backslashes and control
// characters escaped, nothing else.
func jsString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// ociHash: the first nine bytes of SHA-256, in hex.
func ociHash(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:9])
}

func ociPorts(o map[string]any) (from, to any, sp string) {
	d, dok := o["destinationPortRange"].(map[string]any)
	if dok {
		from, to = cloudNum(d["min"]), cloudNum(d["max"])
	}
	if s, ok := o["sourcePortRange"].(map[string]any); ok {
		lo, hi := cloudNum(s["min"]), cloudNum(s["max"])
		sp = jsNum(lo)
		if hi != lo {
			sp += "-" + jsNum(hi)
		}
	}
	return
}

// ociShown is a rule as the card is told it.
func ociShown(r map[string]any, kind string) map[string]any {
	pr := ociStr(r["protocol"])
	if pr == "" {
		if n, ok := r["protocol"].(json.Number); ok {
			pr = string(n)
		}
	}
	proto, ok := ociProto[pr]
	if !ok {
		proto = "p" + cloudText(pr, 4)
	}
	var from, to any
	sp := ""
	if proto == "tcp" {
		from, to, sp = ociPorts(ociObj(r["tcpOptions"]))
	} else if proto == "udp" {
		from, to, sp = ociPorts(ociObj(r["udpOptions"]))
	}
	st := ociStr(r["sourceType"])
	if st == "" {
		st = "CIDR_BLOCK"
	}
	k := "other"
	switch st {
	case "CIDR_BLOCK":
		k = "cidr"
	case "SERVICE_CIDR_BLOCK":
		k = "service"
	case "NETWORK_SECURITY_GROUP":
		k = "group"
	}
	ref := "h:" + ociHash(ociCanon(r, true))
	if kind == "nsg" {
		ref = "id:" + cloudText(r["id"], 80) + "~" + ociHash(ociCanon(r, false))
	}
	out := map[string]any{"ref": ref, "proto": proto, "from": from, "to": to, "src": cloudText(r["source"], 120), "kind": k, "note": cloudText(r["description"], 200)}
	if sp != "" {
		out["sp"] = sp
	}
	if (proto == "icmp" || proto == "icmp6") && r["icmpOptions"] != nil {
		ic := ociObj(r["icmpOptions"])
		var code any
		if ic["code"] != nil {
			code = cloudNum(ic["code"])
		}
		out["icmp"] = []any{cloudNum(ic["type"]), code}
	}
	if b, _ := r["isStateless"].(bool); b {
		out["stateless"] = true
	}
	return out
}

// ociRule is a rule from the card as OCI writes it; nil when it is not one
// this card makes.
func ociRule(raw json.RawMessage, nsg bool) map[string]any {
	var x map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&x) != nil || x == nil {
		return nil
	}
	pk := ociStr(x["proto"])
	proto, ok := ociProtoNum[pk]
	if !ok {
		return nil
	}
	src := strings.TrimSpace(ociStr(x["src"]))
	// an address and a prefix that is one: refused here, not by Oracle
	if !ociSrcRe.MatchString(src) {
		return nil
	}
	if _, err := netip.ParsePrefix(src); err != nil {
		return nil
	}
	r := map[string]any{"protocol": proto, "source": src, "sourceType": "CIDR_BLOCK", "isStateless": false}
	if nsg {
		r["direction"] = "INGRESS"
	}
	// no ports named is every port, as OCI keeps a rule with no options
	if (pk == "tcp" || pk == "udp") && !(x["from"] == nil && x["to"] == nil) {
		fn, fok := x["from"].(json.Number)
		tn, tok := x["to"].(json.Number)
		if !fok || !tok {
			return nil
		}
		from, e1 := strconv.Atoi(string(fn))
		to, e2 := strconv.Atoi(string(tn))
		if e1 != nil || e2 != nil || from < 1 || to < from || to > 65535 {
			return nil
		}
		opt := "tcpOptions"
		if pk == "udp" {
			opt = "udpOptions"
		}
		r[opt] = map[string]any{"destinationPortRange": map[string]any{"min": json.Number(strconv.Itoa(from)), "max": json.Number(strconv.Itoa(to))}}
	}
	if pk == "icmp" || pk == "icmp6" {
		if ic := ociArr(x["icmp"]); len(ic) > 0 && ic[0] != nil {
			tn, ok := ic[0].(json.Number)
			t, err := strconv.Atoi(string(tn))
			if !ok || err != nil || t < 0 || t > 255 {
				return nil
			}
			opt := map[string]any{"type": json.Number(strconv.Itoa(t))}
			if len(ic) > 1 && ic[1] != nil {
				cn, ok := ic[1].(json.Number)
				c, err := strconv.Atoi(string(cn))
				if !ok || err != nil || c < 0 || c > 255 {
					return nil
				}
				opt["code"] = json.Number(strconv.Itoa(c))
			}
			r["icmpOptions"] = opt
		}
	}
	if note := cloudText(x["note"], 200); note != "" {
		r["description"] = note
	}
	return r
}

type ociSet struct {
	ID     string
	Kind   string
	Of     []string
	Subnet string
	Name   string
	Rules  []map[string]any
	Error  string
	listed bool
}

func ociFirewall(ctx context.Context, s *ociSigner, now time.Time) any {
	tenancy := strings.SplitN(s.keyID, "/", 2)[0]
	ins, count, more, f := s.instances(ctx, tenancy)
	if f != nil {
		return ociFailOut(f)
	}
	var mu sync.Mutex
	machines := []map[string]any{}
	sets := map[string]*ociSet{}
	order := []string{}
	var fails []*ociFail
	subnets := map[string]*ociSubnet{}
	addSet := func(id, kind, inst string) *ociSet {
		st := sets[id]
		if st == nil {
			st = &ociSet{ID: id, Kind: kind}
			sets[id] = st
			order = append(order, id)
		}
		st.Of = append(st.Of, inst)
		return st
	}
	ociEach(ociAtOnce, len(ins), func(n int) {
		i := ins[n]
		va, _, vf := s.pages(ctx, "/20160918/vnicAttachments", 1, "compartmentId", i.Compartment, "instanceId", i.ID)
		if vf != nil {
			mu.Lock()
			fails = append(fails, vf)
			mu.Unlock()
			return
		}
		ip4, ip6, priv, mine := []string{}, []string{}, []string{}, []string{}
		has := func(id string) bool {
			for _, x := range mine {
				if x == id {
					return true
				}
			}
			return false
		}
		for _, x := range va {
			a := ociObj(x)
			vnic := ociOCID(a["vnicId"])
			if ociStr(a["lifecycleState"]) != "ATTACHED" || vnic == "" {
				continue
			}
			v := s.calm(ctx, http.MethodGet, "iaas", "/20160918/vnics/"+url.PathEscape(vnic), nil, nil)
			if v.Fail != nil {
				mu.Lock()
				fails = append(fails, v.Fail)
				mu.Unlock()
				continue
			}
			vn := ociObj(v.Data)
			if p := ociStr(vn["publicIp"]); p != "" {
				ip4 = append(ip4, cloudText(p, 40))
			}
			if p := ociStr(vn["privateIp"]); p != "" {
				priv = append(priv, cloudText(p, 40))
			}
			for _, a6 := range ociArr(vn["ipv6Addresses"]) {
				if p, ok := a6.(string); ok {
					ip6 = append(ip6, cloudText(p, 60))
				}
			}
			if sid := ociOCID(vn["subnetId"]); sid != "" {
				mu.Lock()
				sn := subnets[sid]
				if sn == nil {
					sn = &ociSubnet{}
					subnets[sid] = sn
					sn.once.Add(1)
					mu.Unlock()
					sn.res = s.calm(ctx, http.MethodGet, "iaas", "/20160918/subnets/"+url.PathEscape(sid), nil, nil)
					sn.once.Done()
				} else {
					mu.Unlock()
					sn.once.Wait()
				}
				mu.Lock()
				if sn.res.Fail != nil {
					fails = append(fails, sn.res.Fail)
				} else {
					d := ociObj(sn.res.Data)
					for _, id := range ociArr(d["securityListIds"]) {
						sl := ociOCID(id)
						if sl == "" || has(sl) {
							continue
						}
						mine = append(mine, sl)
						st := addSet(sl, "seclist", i.ID)
						st.Subnet = cloudText(d["displayName"], 80)
					}
				}
				mu.Unlock()
			}
			mu.Lock()
			for _, id := range ociArr(vn["nsgIds"]) {
				g := ociOCID(id)
				if g == "" || has(g) {
					continue
				}
				mine = append(mine, g)
				addSet(g, "nsg", i.ID)
			}
			mu.Unlock()
		}
		mu.Lock()
		machines = append(machines, map[string]any{"key": i.ID, "name": i.Name, "state": i.State, "shape": i.Shape, "ad": i.AD, "ip4": ip4, "ip6": ip6, "priv": priv, "sets": mine})
		mu.Unlock()
	})
	// In the order the instances were listed, whichever of them answered
	// first: the sets as each instance names them, and the instances under
	// each set, so the same account reads the same each time.
	pos := make(map[string]int, len(ins))
	for n, i := range ins {
		pos[i.ID] = n
	}
	sort.SliceStable(machines, func(a, b int) bool { return pos[ociStr(machines[a]["key"])] < pos[ociStr(machines[b]["key"])] })
	order = order[:0]
	for _, m := range machines {
		for _, id := range m["sets"].([]string) {
			if st := sets[id]; st != nil && !st.listed {
				st.listed = true
				order = append(order, id)
			}
		}
	}
	for _, st := range sets {
		sort.SliceStable(st.Of, func(a, b int) bool { return pos[st.Of[a]] < pos[st.Of[b]] })
	}
	list := make([]*ociSet, 0, len(order))
	for _, id := range order {
		list = append(list, sets[id])
	}
	ociEach(ociAtOnce, len(list), func(n int) {
		st := list[n]
		if st.Kind == "seclist" {
			r := s.calm(ctx, http.MethodGet, "iaas", "/20160918/securityLists/"+url.PathEscape(st.ID), nil, nil)
			if r.Fail != nil {
				st.Error = r.Fail.Error
				return
			}
			d := ociObj(r.Data)
			st.Name = cloudText(d["displayName"], 80)
			for _, x := range ociArr(d["ingressSecurityRules"]) {
				st.Rules = append(st.Rules, ociShown(ociObj(x), "seclist"))
			}
			return
		}
		var g ociRes
		var rules []any
		var rf *ociFail
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			g = s.calm(ctx, http.MethodGet, "iaas", "/20160918/networkSecurityGroups/"+url.PathEscape(st.ID), nil, nil)
		}()
		go func() {
			defer wg.Done()
			rules, _, rf = s.pages(ctx, "/20160918/networkSecurityGroups/"+url.PathEscape(st.ID)+"/securityRules", 2, "direction", "INGRESS")
		}()
		wg.Wait()
		if rf != nil {
			st.Error = rf.Error
			return
		}
		if g.Fail == nil {
			st.Name = cloudText(ociObj(g.Data)["displayName"], 80)
		}
		for _, x := range rules {
			o := ociObj(x)
			if ociStr(o["direction"]) == "INGRESS" {
				st.Rules = append(st.Rules, ociShown(o, "nsg"))
			}
		}
	})
	if len(machines) == 0 && len(fails) > 0 {
		for _, f := range fails {
			if f.Error == "no-access" {
				return ociFailOut(f)
			}
		}
		return ociFailOut(fails[0])
	}
	sort.SliceStable(machines, func(a, b int) bool {
		x, y := ociStr(machines[a]["name"]), ociStr(machines[b]["name"])
		if lx, ly := strings.ToLower(x), strings.ToLower(y); lx != ly {
			return lx < ly
		}
		return x < y
	})
	setsOut := make([]map[string]any, 0, len(list))
	for _, st := range list {
		o := map[string]any{"id": st.ID, "kind": st.Kind, "of": st.Of}
		if st.Kind == "seclist" {
			o["subnet"] = st.Subnet
		}
		if st.Error != "" {
			o["error"] = st.Error
		} else {
			o["name"] = st.Name
			rules := st.Rules
			if rules == nil {
				rules = []map[string]any{}
			}
			o["rules"] = rules
		}
		setsOut = append(setsOut, o)
	}
	partial := ""
	if len(fails) > 0 {
		partial = fails[0].Error
	}
	return map[string]any{"ok": true, "region": s.region, "captured_at": now.Unix(), "machines": machines, "sets": setsOut, "partial": partial, "count": count, "more": more}
}

type ociSubnet struct {
	once sync.WaitGroup
	res  ociRes
}

// ociTally: what became of each rule asked for.
func ociTally(add, rm []string, out map[string]any) map[string]any {
	n := func(list []string, v string) int {
		c := 0
		for _, x := range list {
			if x == v {
				c++
			}
		}
		return c
	}
	out["added"] = n(add, "added")
	out["existed"] = n(add, "existed")
	out["removed"] = n(rm, "removed")
	out["gone"] = n(rm, "gone")
	out["did"] = map[string]any{"add": add, "rm": rm}
	return out
}

// ociRefused: a refusal once part of a change was written: its kind, and
// what became of each rule as far as it went (as the site's
// functions/_lib/cloudep.js told it until 2026-12-14: the counts above zero,
// and did).
func ociRefused(code string, add, rm []string) map[string]any {
	o := map[string]any{"ok": false, "error": code}
	t := ociTally(add, rm, map[string]any{})
	for _, k := range []string{"added", "existed", "removed", "gone"} {
		if t[k].(int) > 0 {
			o[k] = t[k]
		}
	}
	o["did"] = t["did"]
	return o
}

// ociChange: rules added to one set and others taken from it. A security
// list is written whole, once: read now, changed by these rules, written back
// only if no one has written it since (its etag). A network security group
// takes the added ones first, then the removed ones, so a source moved to a
// new address keeps its way in. A rule to be taken is named by what it let
// in when it was read: an NSG rule changed since in place, or a list rule no
// longer there while others are added (a source moved), writes nothing.
func ociChange(ctx context.Context, s *ociSigner, set, kind string, add []json.RawMessage, remove []string) map[string]any {
	if !ociOCIDRe.MatchString(set) || (kind != "seclist" && kind != "nsg") || len(add)+len(remove) < 1 || len(add) > 40 || len(remove) > 40 {
		return cloudFail("bad-request")
	}
	nsg := kind == "nsg"
	want := make([]map[string]any, len(add))
	for i, a := range add {
		if want[i] = ociRule(a, nsg); want[i] == nil {
			return cloudFail("bad-rule")
		}
	}
	ref := ociSeclistRef
	if nsg {
		ref = ociNSGRef
	}
	for _, r := range remove {
		if !ref.MatchString(r) {
			return cloudFail("bad-request")
		}
	}
	base := "/20160918/securityLists/" + url.PathEscape(set)
	if nsg {
		base = "/20160918/networkSecurityGroups/" + url.PathEscape(set)
	}
	didAdd, didRm := make([]string, len(want)), make([]string, len(remove))
	if nsg {
		got, _, f := s.pages(ctx, base+"/securityRules", 3, "direction", "INGRESS")
		if f != nil {
			return ociFailOut(f)
		}
		var have []map[string]any
		for _, x := range got {
			if o := ociObj(x); ociStr(o["direction"]) == "INGRESS" {
				have = append(have, o)
			}
		}
		marks := make([]string, len(have))
		for i, x := range have {
			marks[i] = ociHash(ociCanon(x, false))
		}
		type rmAt struct {
			i  int
			id string
			at int
		}
		var ids []rmAt
		for i, r := range remove {
			m := ociNSGRef.FindStringSubmatch(r)
			id, mark := m[1], m[2]
			at := -1
			for k, x := range have {
				if ociStr(x["id"]) == id {
					at = k
					break
				}
			}
			dup := false
			for _, x := range ids {
				if x.id == id {
					dup = true
				}
			}
			if at < 0 || dup {
				didRm[i] = "gone"
				continue
			}
			if marks[at] != mark {
				return cloudFail("changed")
			}
			ids = append(ids, rmAt{i, id, at})
		}
		// a rule taken away and the same let back in, in one request, is not
		// a change this makes
		leaving := map[string]bool{}
		for _, x := range ids {
			leaving[ociCanon(have[x.at], false)] = true
		}
		for _, w := range want {
			if leaving[ociCanon(w, false)] {
				return cloudFail("bad-request")
			}
		}
		type freshAt struct {
			i int
			w map[string]any
		}
		var fresh []freshAt
		for i, w := range want {
			bw := ociCanon(w, false)
			found := false
			for _, x := range have {
				if ociCanon(x, false) == bw {
					found = true
				}
			}
			for _, f := range fresh {
				if ociCanon(f.w, false) == bw {
					found = true
				}
			}
			if found {
				didAdd[i] = "existed"
			} else {
				fresh = append(fresh, freshAt{i, w})
			}
		}
		for k := 0; k < len(fresh); k += ociNSGBatch {
			part := fresh[k:min(k+ociNSGBatch, len(fresh))]
			rules := make([]map[string]any, len(part))
			for j, f := range part {
				rules[j] = f.w
			}
			a := s.calm(ctx, http.MethodPost, "iaas", base+"/actions/addSecurityRules", map[string]any{"securityRules": rules}, nil)
			if a.Fail != nil {
				return ociRefused(a.Fail.Error, didAdd, didRm)
			}
			for _, f := range part {
				didAdd[f.i] = "added"
			}
		}
		for k := 0; k < len(ids); k += ociNSGBatch {
			part := ids[k:min(k+ociNSGBatch, len(ids))]
			rid := make([]string, len(part))
			for j, x := range part {
				rid[j] = x.id
			}
			d := s.calm(ctx, http.MethodPost, "iaas", base+"/actions/removeSecurityRules", map[string]any{"securityRuleIds": rid}, nil)
			if d.Fail != nil {
				return ociRefused(d.Fail.Error, didAdd, didRm)
			}
			for _, x := range part {
				didRm[x.i] = "removed"
			}
		}
		return ociTally(didAdd, didRm, map[string]any{"ok": true})
	}
	g := s.calm(ctx, http.MethodGet, "iaas", base, nil, nil)
	if g.Fail != nil {
		return ociFailOut(g.Fail)
	}
	// the list as it is, or nothing is written: a security list always says
	// its ingress rules, even when there are none
	rules, listed := ociObj(g.Data)["ingressSecurityRules"].([]any)
	if !listed {
		return cloudFail("unreachable")
	}
	hashes := make([]string, len(rules))
	for i, x := range rules {
		hashes[i] = ociHash(ociCanon(ociObj(x), true))
	}
	drop := map[int]bool{}
	lost := false
	for i, r := range remove {
		h := r[2:]
		at := -1
		for k, x := range hashes {
			if x == h {
				at = k
				break
			}
		}
		switch {
		case at < 0:
			didRm[i] = "gone"
			lost = true
		case drop[at]:
			didRm[i] = "gone"
		default:
			drop[at] = true
			didRm[i] = "removed"
		}
	}
	if lost && len(want) > 0 {
		return cloudFail("changed")
	}
	next := []any{}
	for i, x := range rules {
		if !drop[i] {
			next = append(next, x)
		}
	}
	for i, w := range want {
		bw := ociCanon(w, false)
		found := false
		for _, x := range next {
			if ociCanon(ociObj(x), false) == bw {
				found = true
				break
			}
		}
		if found {
			didAdd[i] = "existed"
		} else {
			next = append(next, w)
			didAdd[i] = "added"
		}
	}
	t := ociTally(didAdd, didRm, map[string]any{"ok": true})
	if t["added"].(int) == 0 && t["removed"].(int) == 0 {
		return t
	}
	if len(next) > 200 {
		return cloudFail("full")
	}
	if g.ETag == "" {
		return cloudFail("refused")
	}
	u := s.call(ctx, http.MethodPut, "iaas", base, map[string]any{"ingressSecurityRules": next}, map[string]string{"if-match": g.ETag})
	if u.Fail != nil {
		return ociFailOut(u.Fail)
	}
	return t
}

// ── one instance: what Oracle says of it, its last 24 hours, its power ──

// ociActions: what a card may ask of an instance in each state: nothing
// while it is starting, stopping, moving, being imaged or terminated.
var ociActions = map[string][]string{"RUNNING": {"stop", "reboot", "poweroff", "reset"}, "STOPPED": {"start"}}

// ociAction: each as InstanceAction names it. stop and reboot ask the
// operating system to shut down first; poweroff and reset do not ask.
var ociAction = map[string]string{"start": "START", "stop": "SOFTSTOP", "reboot": "SOFTRESET", "poweroff": "STOP", "reset": "RESET"}

func ociVPUs(n float64) string {
	switch {
	case n == 0:
		return "Lower Cost"
	case n == 10:
		return "Balanced"
	case n == 20:
		return "Higher Performance"
	case n >= 30 && n <= 120:
		return "Ultra High Performance"
	}
	return ""
}

const ociWindow = 5 * time.Minute

type ociSeries struct{ metric, stat, key string }

// What the Compute Instance Monitoring plugin reports (oci_computeagent):
// CPU and memory in percent of the whole instance, and the bytes through its
// disks and its network as rates. CPU is asked twice, for its mean and for
// the highest reading in each window.
var ociSeriesList = []ociSeries{
	{"CpuUtilization", "mean", "cpu"},
	{"CpuUtilization", "max", "cpu_max"},
	{"MemoryUtilization", "mean", "mem"},
	{"NetworksBytesIn", "rate", "net_in"},
	{"NetworksBytesOut", "rate", "net_out"},
	{"DiskBytesRead", "rate", "disk_r"},
	{"DiskBytesWritten", "rate", "disk_w"},
}

type ociWin struct {
	sum, top float64
	n        int
}

// readings: one measure from `from` to now, a window at a time.
func (s *ociSigner) readings(ctx context.Context, comp, ref string, m ociSeries, from, now time.Time) (map[int64]*ociWin, *ociFail) {
	r := s.call(ctx, http.MethodPost, "telemetry", "/20180401/metrics/actions/summarizeMetricsData?"+ociQ("compartmentId", comp), map[string]any{
		"namespace":  "oci_computeagent",
		"query":      m.metric + `[5m]{resourceId = "` + ref + `"}.` + m.stat + "()",
		"startTime":  from.UTC().Format("2006-01-02T15:04:05.000Z"),
		"endTime":    now.UTC().Format("2006-01-02T15:04:05.000Z"),
		"resolution": "5m",
	}, nil)
	if r.Fail != nil {
		return nil, r.Fail
	}
	at := map[int64]*ociWin{}
	for _, st := range ociArr(r.Data) {
		for _, p := range ociArr(ociObj(st)["aggregatedDatapoints"]) {
			o := ociObj(p)
			t, err := time.Parse(time.RFC3339Nano, ociStr(o["timestamp"]))
			nv, ok := o["value"].(json.Number)
			if err != nil || !ok {
				continue
			}
			v, err := nv.Float64()
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
				continue
			}
			k := t.UnixMilli()
			w := at[k]
			if w == nil {
				w = &ociWin{top: v}
				at[k] = w
			}
			w.sum += v
			w.n++
			w.top = math.Max(w.top, v)
		}
	}
	return at, nil
}

// ociHourly puts a measure's windows into the 24 hours from `from`.
func ociHourly(at map[int64]*ociWin, m ociSeries, from time.Time, out map[string]any) {
	pct := func(v float64) float64 { return math.Min(100, math.Max(0, v)) }
	val := make([]*float64, 24)
	n := make([]int, 24)
	f := from.UnixMilli()
	for t, w := range at {
		h := int(math.Floor(float64(t-ociWindow.Milliseconds()-f) / 3600000))
		if h < 0 || h > 23 {
			continue
		}
		cur := 0.0
		had := val[h] != nil
		if had {
			cur = *val[h]
		}
		switch m.stat {
		case "rate":
			v := w.sum / float64(w.n)
			if v < 0 {
				continue
			}
			cur += v * ociWindow.Seconds()
		case "max":
			cur = math.Max(cur, pct(w.top))
		default:
			cur += pct(w.sum / float64(w.n))
		}
		val[h] = &cur
		n[h]++
	}
	any0 := false
	for _, c := range n {
		if c > 0 {
			any0 = true
		}
	}
	if !any0 {
		return
	}
	list := make([]any, 24)
	for h, v := range val {
		if v == nil {
			continue
		}
		switch m.stat {
		case "rate":
			list[h] = math.Round(*v)
		case "mean":
			list[h] = ociRound(*v/float64(n[h]), 1)
		default:
			list[h] = ociRound(*v, 1)
		}
	}
	out[m.key] = list
}

// bootVolume: the instance's boot volume and whether a backup policy is on it.
func (s *ociSigner) bootVolume(ctx context.Context, comp, ad, ref string, spare bool) map[string]any {
	out := map[string]any{}
	a := s.call(ctx, http.MethodGet, "iaas", "/20160918/bootVolumeAttachments?"+ociQ("availabilityDomain", ad, "compartmentId", comp, "instanceId", ref), nil, nil)
	vol := ""
	for _, x := range ociArr(a.Data) {
		o := ociObj(x)
		st := ociStr(o["lifecycleState"])
		if (st == "ATTACHED" || st == "ATTACHING") && ociOCID(o["bootVolumeId"]) != "" {
			vol = ociOCID(o["bootVolumeId"])
			break
		}
	}
	if vol == "" {
		return out
	}
	var v, p ociRes
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		v = s.call(ctx, http.MethodGet, "iaas", "/20160918/bootVolumes/"+url.PathEscape(vol), nil, nil)
	}()
	go func() {
		defer wg.Done()
		p = s.call(ctx, http.MethodGet, "iaas", "/20160918/volumeBackupPolicyAssignments?"+ociQ("assetId", vol), nil, nil)
	}()
	wg.Wait()
	vd, vok := v.Data.(map[string]any)
	if vok {
		gb := cloudNum(vd["sizeInGBs"])
		if gb == 0 {
			gb = math.Round(cloudNum(vd["sizeInMBs"]) / 1024)
		}
		out["disk"] = map[string]any{"name": cloudText(vd["displayName"], 80), "gb": gb, "kind": ociVPUs(cloudNum(vd["vpusPerGB"])), "boot": true}
	}
	pl, pok := p.Data.([]any)
	if !pok {
		return out
	}
	if len(pl) > 0 {
		out["backups"] = true
		return out
	}
	if !vok {
		return out
	}
	group := vd["volumeGroupId"]
	if gs, isStr := group.(string); group == nil || (isStr && gs == "") {
		out["backups"] = false
		return out
	}
	gid := ociOCID(group)
	if !spare || gid == "" {
		return out
	}
	g := s.call(ctx, http.MethodGet, "iaas", "/20160918/volumeBackupPolicyAssignments?"+ociQ("assetId", gid), nil, nil)
	if gl, ok := g.Data.([]any); ok {
		out["backups"] = len(gl) > 0
	}
	return out
}

// ociTags: the instance's own tags, 'key=value' or 'key'. Oracle's default
// tags and a tag that holds an e-mail address are left out.
func ociTags(i map[string]any) []string {
	out := []string{}
	put := func(k string, v any) {
		key := cloudText(k, 60)
		val := ""
		switch x := v.(type) {
		case string:
			val = cloudText(x, 120)
		case json.Number:
			val = cloudText(string(x), 120)
		case bool:
			val = strconv.FormatBool(x)
		}
		if key == "" || len(out) >= 24 || ociMailRe.MatchString(key+" "+val) {
			return
		}
		if val != "" {
			out = append(out, key+"="+val)
		} else {
			out = append(out, key)
		}
	}
	ff := ociObj(i["freeformTags"])
	ks := make([]string, 0, len(ff))
	for k := range ff {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	for _, k := range ks {
		put(k, ff[k])
	}
	dt := ociObj(i["definedTags"])
	ns := make([]string, 0, len(dt))
	for k := range dt {
		ns = append(ns, k)
	}
	sort.Strings(ns)
	for _, n := range ns {
		inner, ok := dt[n].(map[string]any)
		if n == "Oracle-Tags" || !ok {
			continue
		}
		ik := make([]string, 0, len(inner))
		for k := range inner {
			ik = append(ik, k)
		}
		sort.Strings(ik)
		for _, k := range ik {
			put(n+"."+k, inner[k])
		}
	}
	return out
}

func ociDetail(ctx context.Context, s *ociSigner, ref string, now time.Time) any {
	if !ociInstanceRe.MatchString(ref) {
		return cloudFail("bad-request")
	}
	g := s.calm(ctx, http.MethodGet, "iaas", "/20160918/instances/"+url.PathEscape(ref), nil, nil)
	if g.Fail != nil {
		if g.Fail.Status == 404 {
			return cloudFail("gone")
		}
		return ociFailOut(g.Fail)
	}
	i := ociObj(g.Data)
	state := cloudText(i["lifecycleState"], 20)
	if state == "TERMINATED" {
		return cloudFail("gone")
	}
	comp := ociOCID(i["compartmentId"])
	ad := ""
	if a := ociStr(i["availabilityDomain"]); ociADRe.MatchString(a) {
		ad = a
	}
	image := ociOCID(ociObj(i["sourceDetails"])["imageId"])
	if image == "" {
		image = ociOCID(i["imageId"])
	}
	from := now.Truncate(time.Hour).Add(-23 * time.Hour)
	spare := ociDetailCalls - int(atomic.LoadInt32(&s.n))
	if image != "" {
		spare--
	}
	if comp != "" && ad != "" {
		spare -= 3
	}
	if comp != "" {
		spare -= len(ociSeriesList)
	}
	var img ociRes
	var boot map[string]any
	type got struct {
		at   map[int64]*ociWin
		fail *ociFail
	}
	gots := make([]got, len(ociSeriesList))
	var wg sync.WaitGroup
	if image != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			img = s.call(ctx, http.MethodGet, "iaas", "/20160918/images/"+url.PathEscape(image), nil, nil)
		}()
	}
	if comp != "" && ad != "" {
		wg.Add(1)
		go func() { defer wg.Done(); boot = s.bootVolume(ctx, comp, ad, ref, spare > 0) }()
	}
	if comp != "" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ociEach(3, len(ociSeriesList), func(k int) {
				at, f := s.readings(ctx, comp, ref, ociSeriesList[k], from, now)
				gots[k] = got{at, f}
			})
		}()
	}
	wg.Wait()
	info := map[string]any{}
	if d, ok := img.Data.(map[string]any); ok {
		a, b := cloudText(d["operatingSystem"], 60), cloudText(d["operatingSystemVersion"], 30)
		var os string
		switch {
		case a != "" && b != "" && a == b:
			os = a
		case a != "" && b != "":
			os = a + " " + b
		default:
			os = a + b
		}
		if os == "" {
			os = cloudText(d["displayName"], 120)
		}
		if os != "" {
			info["os"] = os
		}
	}
	if boot != nil {
		if d, ok := boot["disk"]; ok {
			info["disks"] = []any{d}
		}
		if b, ok := boot["backups"].(bool); ok {
			info["backups"] = b
		}
	}
	if tags := ociTags(i); len(tags) > 0 {
		info["tags"] = tags
	}
	series := map[string]any{}
	errText := ""
	if comp == "" {
		errText = "refused"
	} else {
		out := map[string]any{"from": from.Unix(), "step": 3600}
		read := 0
		for k, r := range gots {
			if r.fail != nil {
				if errText == "" {
					errText = r.fail.Error
				}
				continue
			}
			read++
			ociHourly(r.at, ociSeriesList[k], from, out)
		}
		if read > 0 {
			series = out
		}
	}
	name := cloudText(i["displayName"], 80)
	if name == "" {
		name = ref[len(ref)-8:]
	}
	acts := append([]string{}, ociActions[state]...)
	out := map[string]any{"ok": true, "captured_at": now.Unix(), "ref": ref, "name": name, "state": state, "actions": acts, "info": info, "series": series}
	if errText != "" {
		out["series_error"] = errText
	}
	return out
}

// ociPower: an instance started, stopped, restarted, powered off or reset.
// Oracle answers 404 both for an instance it does not have and for one the
// key may not act on, so a 404 is followed by reading the instance.
func ociPower(ctx context.Context, s *ociSigner, ref, action string) map[string]any {
	act, ok := ociAction[action]
	if !ociInstanceRe.MatchString(ref) || !ok {
		return cloudFail("bad-request")
	}
	tok := make([]byte, 16)
	rand.Read(tok)
	path := "/20160918/instances/" + url.PathEscape(ref)
	r := s.calm(ctx, http.MethodPost, "iaas", path+"?action="+act, "", map[string]string{"opc-retry-token": hex.EncodeToString(tok)})
	if r.Fail == nil {
		return map[string]any{"ok": true, "state": cloudText(ociObj(r.Data)["lifecycleState"], 20)}
	}
	if r.Fail.Status != 404 {
		return ociFailOut(r.Fail)
	}
	g := s.calm(ctx, http.MethodGet, "iaas", path, nil, nil)
	if g.Fail == nil {
		if ociStr(ociObj(g.Data)["lifecycleState"]) == "TERMINATED" {
			return cloudFail("gone")
		}
		return cloudFail("no-access")
	}
	if g.Fail.Status == 404 {
		return cloudFail("gone")
	}
	return ociFailOut(g.Fail)
}
