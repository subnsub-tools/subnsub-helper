package main

// ── AWS, asked with an access key kept here (cloud.go) ──
//
// What functions/_lib/aws.js, ec2.js, lightsail.js and awslist.js did on the
// site's server until 2026-12-14, done here instead, answering in the same
// shapes so the Dashboard's AWS and Firewalls cards draw it as they did
// (user 2026-11-30 for the cards, 2026-12-03 for one card a provider;
// 2026-12-13 for where it runs: every request is made by the helper).
//
// The key is an IAM user's long-term one (AKIA…). Each request is signed
// with its secret (Signature Version 4) and sent to AWS's own hosts alone
// (ec2, monitoring, sts, rds, elasticloadbalancing, acm and
// lightsail.<region>.amazonaws.com, ce.us-east-1, s3.us-east-1,
// route53domains.us-east-1, route53 and cloudfront.amazonaws.com), the
// region checked for its shape first, never across a redirect. AWS's own
// error text is not passed on, only which kind of refusal it was; nor is the
// account's number, only a mark made of it (awsWhose).
//
// What is asked of the key, with no region (q.op):
//   where   the regions one service (svc: ec2 or ls) has instances in
//   bill    what the account has cost, this month and last (Cost Explorer,
//           which charges USD 0.01 a request: the card asks at most every 12
//           hours, with its switch on)
//   list    what else the account has, a kind at a time (cloud_awslist.go)
// and of one service in one region (svc, region): summary, firewall,
// detail, a change of one set's rules, an action asked of an instance
// (cloud_ec2.go, cloud_lightsail.go).

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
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
	"time"
	"unicode"
)

const (
	awsKeysMax = 8
	awsCallMS  = 15 * time.Second
	awsBodyMax = 4 << 20
	// awsPerMinute: a card asks where, the bill, each region's summary and
	// what else the account has on one press; as many as the site took.
	awsPerMinute = 120
)

var (
	awsKeyIDRe  = regexp.MustCompile(`^AKIA[A-Z0-9]{12,28}$`)
	awsSecretRe = regexp.MustCompile(`^[A-Za-z0-9/+=]{30,80}$`)
	awsRegionRe = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]+){1,3}-\d$`)
)

// awsWait: the pause before a throttled request is tried again; the tests
// make it shorter.
var awsWait = 900 * time.Millisecond

// awsURL is where a request for host goes; the tests point it elsewhere.
var awsURL = func(host, pathQuery string) string { return "https://" + host + pathQuery }

// awsNow is the time a request is signed for and a reading is of; the tests
// fix it.
var awsNow = time.Now

func init() {
	cloudProviders["aws"] = &cloudProvider{
		Name:      "AWS",
		Max:       awsKeysMax,
		PerMinute: awsPerMinute,
		Check:     awsCheck,
		Public:    []string{"keyId"},
		Read:      awsRead,
		Change: func(ctx context.Context, k cloudKey, c cloudChange) map[string]any {
			key := awsKeyOf(k)
			if !awsRegionOK(c.Region) {
				return cloudFail("bad-request")
			}
			switch c.Svc {
			case "ec2":
				return cloudTold(ec2Change(awsAt(ctx, key, c.Region, awsNow(), awsCallMS), c.Set, c.Kind, c.Add, c.Remove))
			case "ls":
				return cloudTold(lsChange(awsAt(ctx, key, c.Region, awsNow(), awsCallMS), c.Set, c.Add, c.Remove))
			}
			return cloudFail("bad-request")
		},
		Power: func(ctx context.Context, k cloudKey, q cloudQuery) map[string]any {
			key := awsKeyOf(k)
			if !awsRegionOK(q.Region) || !cloudPowerAction[q.Action] || !cloudRefOK(q.Ref) {
				return cloudFail("bad-request")
			}
			switch q.Svc {
			case "ec2":
				return cloudTold(ec2Power(awsAt(ctx, key, q.Region, awsNow(), awsCallMS), q.Ref, q.Action))
			case "ls":
				return cloudTold(lsPower(awsAt(ctx, key, q.Region, awsNow(), awsCallMS), q.Ref, q.Action))
			}
			return cloudFail("bad-request")
		},
	}
}

// awsCheck: an IAM user's access key, trimmed; the account it names is the
// key's own ID (another key of the same account is kept beside it, as the
// card kept it).
func awsCheck(f map[string]string) (map[string]string, string, string) {
	c := map[string]string{"keyId": strings.TrimSpace(f["keyId"]), "secret": strings.TrimSpace(f["secret"])}
	if !awsKeyIDRe.MatchString(c["keyId"]) || !awsSecretRe.MatchString(c["secret"]) {
		return nil, "", "bad-token-shape"
	}
	return c, c["keyId"], ""
}

// awsRegionOK: a region of AWS's commercial partition. China's (cn-) and the
// government and isolated ones (-gov-, -iso…-) are on hosts of their own,
// not asked.
func awsRegionOK(s string) bool {
	if !awsRegionRe.MatchString(s) || strings.HasPrefix(s, "cn-") {
		return false
	}
	r := s[3:]
	if strings.HasPrefix(r, "gov-") || strings.HasPrefix(r, "iso-") {
		return false
	}
	if strings.HasPrefix(r, "iso") && len(r) > 4 && r[3] >= 'a' && r[3] <= 'z' && r[4] == '-' {
		return false
	}
	return true
}

type awsKey struct{ id, secret string }

func awsKeyOf(k cloudKey) awsKey { return awsKey{id: k.F["keyId"], secret: k.F["secret"]} }

func awsRead(ctx context.Context, k cloudKey, q cloudQuery) any {
	key, now := awsKeyOf(k), awsNow()
	var out map[string]any
	switch q.Op {
	case "where":
		out = awsWhere(ctx, key, q.Svc, q.Known, now)
	case "bill":
		out = awsBill(ctx, key, q.Not, now)
	case "list":
		out = awsList(ctx, key, q.What, q.Regions, q.From, now)
	case "summary", "firewall", "detail":
		if !awsRegionOK(q.Region) || (q.Op == "detail" && !cloudRefOK(q.Ref)) {
			return cloudFail("bad-request")
		}
		x := awsAt(ctx, key, q.Region, now, awsCallMS)
		switch {
		case q.Svc == "ec2" && q.Op == "summary":
			out = ec2Summary(x)
		case q.Svc == "ec2" && q.Op == "firewall":
			out = ec2Firewall(x)
		case q.Svc == "ec2":
			out = cloudBare(ec2Detail(x, q.Ref))
		case q.Svc == "ls" && q.Op == "summary":
			out = lsSummary(x)
		case q.Svc == "ls" && q.Op == "firewall":
			out = lsFirewall(x)
		case q.Svc == "ls":
			out = cloudBare(lsDetail(x, q.Ref))
		default:
			return cloudFail("bad-request")
		}
	default:
		return cloudFail("bad-request")
	}
	return cloudTold(out)
}

// ── what the site's endpoints did to every answer (functions/_lib/cloudep.js, until 2026-12-14) ──

var (
	cloudOwnerRe = regexp.MustCompile(`^[0-9a-f]{16}$`)
	cloudDid     = map[string]bool{"added": true, "existed": true, "removed": true, "gone": true, "": true}
	// cloudPowerAction: what a card may ask of an instance.
	cloudPowerAction = map[string]bool{"start": true, "stop": true, "reboot": true, "poweroff": true, "reset": true}
)

// cloudRefOK: the shape any instance's ref has before its provider's code
// looks closer: 1 to 1024 printable ASCII characters, no space.
func cloudRefOK(s string) bool {
	if len(s) < 1 || len(s) > 1024 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// cloudTold: a refusal says its kind alone, never the provider's words;
// once part of a change was written, also what became of each rule asked
// for; and whose the key is, where that was found.
func cloudTold(out map[string]any) map[string]any {
	if out == nil {
		return cloudFail("refused")
	}
	if ok, _ := out["ok"].(bool); ok {
		return out
	}
	e, _ := out["error"].(string)
	if e == "" {
		e = "refused"
	}
	o := map[string]any{"ok": false, "error": e}
	if w, _ := out["owner"].(string); cloudOwnerRe.MatchString(w) {
		o["owner"] = w
	}
	d, _ := out["did"].(map[string]any)
	add, aok := d["add"].([]string)
	rm, rok := d["rm"].([]string)
	all := aok && rok
	for _, v := range append(append([]string{}, add...), rm...) {
		if !cloudDid[v] {
			all = false
		}
	}
	if all {
		for _, k := range []string{"added", "existed", "removed", "gone"} {
			if n, _ := out[k].(int); n > 0 {
				o[k] = n
			}
		}
		o["did"] = map[string]any{"add": add, "rm": rm}
	} else if n, _ := out["added"].(int); n > 0 {
		o["added"] = n
	}
	return o
}

// cloudBare: an instance's tags, less any that carries an e-mail address
// (who made it, as some providers and tools tag a machine).
func cloudBare(out map[string]any) map[string]any {
	if ok, _ := out["ok"].(bool); !ok {
		return out
	}
	info, _ := out["info"].(map[string]any)
	if tags, has := info["tags"].([]string); has {
		keep := []string{}
		for _, t := range tags {
			if !ociMailRe.MatchString(t) {
				keep = append(keep, t)
			}
		}
		info["tags"] = keep
	}
	return out
}

// ── the text the providers answer with ──

// cloudCut: a provider's string as it is shown: control characters and
// angle brackets made spaces, trimmed, at most n characters.
func cloudCut(s string, n int) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '<' || r == '>' {
			return ' '
		}
		return r
	}, s))
	if len(s) > n {
		if r := []rune(s); len(r) > n {
			s = string(r[:n])
		}
	}
	return s
}

// cloudFin: a number written as text, as JavaScript's parseFloat reads it
// (the number the text begins with), 0 where it is none.
func cloudFin(s string) float64 {
	m := jsFloatRe.FindString(strings.TrimLeftFunc(s, func(r rune) bool { return unicode.IsSpace(r) || r == '\ufeff' }))
	f, err := strconv.ParseFloat(m, 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
		return 0
	}
	return f
}

var jsFloatRe = regexp.MustCompile(`^[+-]?(?:Infinity|(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?)`)

// cloudWhen: an ISO 8601 time as seconds, 0 where it is none.
func cloudWhen(s string) int64 {
	s = strings.TrimSpace(s)
	for _, l := range []string{time.RFC3339Nano, "2006-01-02T15:04:05Z0700", "2006-01-02T15:04Z07:00", "2006-01-02"} {
		if t, err := time.Parse(l, s); err == nil {
			if u := t.UnixMilli(); u > 0 {
				return u / 1000
			}
			return 0
		}
	}
	return 0
}

// jsRound: to the nearest whole number as JavaScript's Math.round has it, a
// half always up (-1.5 to -1, where math.Round gives -2), as the site's
// endpoints rounded: a bill less its credits may be below zero.
func jsRound(v float64) float64 {
	r := math.Floor(v)
	if v-r >= 0.5 {
		r++
	}
	return r
}

func cloudR1(v float64) float64 { return jsRound(v*10) / 10 }
func cloudR2(v float64) float64 { return jsRound(v*100) / 100 }
func cloudR4(v float64) float64 { return jsRound(v*10000) / 10000 }

// cloudPct: RFC 3986, as a query string is written and signed.
func cloudPct(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
		}
	}
	return b.String()
}

// cloudSearch: a query string, its names in order.
func cloudSearch(q map[string]string) string {
	names := make([]string, 0, len(q))
	for k := range q {
		names = append(names, k)
	}
	sort.Strings(names)
	parts := make([]string, len(names))
	for i, k := range names {
		parts[i] = cloudPct(k) + "=" + cloudPct(q[k])
	}
	return strings.Join(parts, "&")
}

func sha256Hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func hmacSHA256(key []byte, s string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(s))
	return m.Sum(nil)
}

// cloudPause waits d, or less when ctx ends.
func cloudPause(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// ── the XML the Query APIs answer in ──

// A small reader for it: elements and their text, nothing more. Attributes
// (the root's xmlns) are passed over and a namespace prefix dropped; CDATA is
// read as text; comments and the declaration are skipped. A document type
// (and with it any entity it would declare) is refused, as is anything
// malformed. The five entities XML predefines and numeric ones are read; any
// other is left as written. It goes through the text once, without
// recursion, and gives up past awsBodyMax bytes, 64 levels or 200,000
// elements. → the document (its n is ""), or nil.
type axNode struct {
	n string
	k []*axNode
	t string
}

var (
	axEntRe = regexp.MustCompile(`&(?:#x([0-9a-fA-F]{1,6})|#(\d{1,7})|(amp|lt|gt|quot|apos));`)
	axTagRe = regexp.MustCompile(`^([A-Za-z_][\w.-]*(?::[A-Za-z_][\w.-]*)?)(?:\s|$)`)
	axEnt   = map[string]string{"amp": "&", "lt": "<", "gt": ">", "quot": `"`, "apos": "'"}
)

func axUnent(s string) string {
	if !strings.Contains(s, "&") {
		return s
	}
	return axEntRe.ReplaceAllStringFunc(s, func(m string) string {
		g := axEntRe.FindStringSubmatch(m)
		if g[3] != "" {
			return axEnt[g[3]]
		}
		var cp int64
		if g[1] != "" {
			cp, _ = strconv.ParseInt(g[1], 16, 64)
		} else {
			cp, _ = strconv.ParseInt(g[2], 10, 64)
		}
		if cp > 0 && cp <= 0x10ffff && (cp < 0xd800 || cp > 0xdfff) {
			return string(rune(cp))
		}
		return "�"
	})
}

func axLocal(s string) string { return s[strings.Index(s, ":")+1:] }

func axParse(s string) *axNode {
	if len(s) > awsBodyMax {
		return nil
	}
	root := &axNode{}
	stack := []*axNode{root}
	i, nodes := 0, 0
	put := func(t string) {
		top := stack[len(stack)-1]
		if top != root && len(top.t) < 16384 {
			top.t += t
		}
	}
	for i < len(s) {
		lt := strings.IndexByte(s[i:], '<')
		if lt == -1 {
			put(axUnent(s[i:]))
			break
		}
		lt += i
		if lt > i {
			put(axUnent(s[i:lt]))
		}
		switch {
		case strings.HasPrefix(s[lt:], "<!--"):
			e := strings.Index(s[lt+4:], "-->")
			if e == -1 {
				return nil
			}
			i = lt + 4 + e + 3
			continue
		case strings.HasPrefix(s[lt:], "<![CDATA["):
			e := strings.Index(s[lt+9:], "]]>")
			if e == -1 {
				return nil
			}
			put(s[lt+9 : lt+9+e])
			i = lt + 9 + e + 3
			continue
		case strings.HasPrefix(s[lt:], "<?"):
			e := strings.Index(s[lt+2:], "?>")
			if e == -1 {
				return nil
			}
			i = lt + 2 + e + 2
			continue
		case lt+1 < len(s) && s[lt+1] == '!':
			return nil
		}
		// the tag ends at the first > outside a quoted attribute value
		e, q := lt+1, byte(0)
		for ; e < len(s); e++ {
			ch := s[e]
			if q != 0 {
				if ch == q {
					q = 0
				}
			} else if ch == '"' || ch == '\'' {
				q = ch
			} else if ch == '>' {
				break
			}
		}
		if e >= len(s) {
			return nil
		}
		raw := s[lt+1 : e]
		i = e + 1
		if strings.HasPrefix(raw, "/") {
			top := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			if len(stack) == 0 || top.n != axLocal(strings.TrimSpace(raw[1:])) {
				return nil
			}
			continue
		}
		self := strings.HasSuffix(raw, "/")
		body := raw
		if self {
			body = raw[:len(raw)-1]
		}
		m := axTagRe.FindStringSubmatch(body)
		nodes++
		if m == nil || nodes > 200000 || len(stack) > 64 {
			return nil
		}
		node := &axNode{n: axLocal(m[1])}
		top := stack[len(stack)-1]
		top.k = append(top.k, node)
		if !self {
			stack = append(stack, node)
		}
	}
	if len(stack) != 1 {
		return nil
	}
	return root
}

// the first child of that name; its text; the <item>s of the list of that
// name; the children of that name; the first element of that name anywhere
func axKid(n *axNode, name string) *axNode {
	if n != nil {
		for _, c := range n.k {
			if c.n == name {
				return c
			}
		}
	}
	return nil
}
func axVal(n *axNode, name string) string {
	if c := axKid(n, name); c != nil {
		return strings.TrimSpace(c.t)
	}
	return ""
}
func axItems(n *axNode, name string) []*axNode { return axKids(axKid(n, name), "item") }
func axKids(n *axNode, name string) []*axNode {
	out := []*axNode{}
	if n != nil {
		for _, c := range n.k {
			if c.n == name {
				out = append(out, c)
			}
		}
	}
	return out
}
func axFind(n *axNode, name string) *axNode {
	if n == nil {
		return nil
	}
	st := []*axNode{n}
	for len(st) > 0 {
		x := st[len(st)-1]
		st = st[:len(st)-1]
		if x.n == name {
			return x
		}
		for j := len(x.k) - 1; j >= 0; j-- {
			st = append(st, x.k[j])
		}
	}
	return nil
}

// ── signing ──

// Signature Version 4 over one request
// (https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html):
// the canonical request (the method, the path, the query string, each signed
// header as name:value in the order of their names, the names, the SHA-256
// of the body), the string to sign over it, and a key derived from the
// secret for the day, the region and the service. → the headers to send
// (all but host) with the Authorization header.
var awsSpaces = regexp.MustCompile(` +`)

func awsSign(keyID, secret, region, service, method, host, path, query string, headers map[string]string, body, amz string) map[string]string {
	date := amz[:8]
	h := map[string]string{"host": host, "x-amz-date": amz}
	for k, v := range headers {
		h[strings.ToLower(k)] = v
	}
	names := make([]string, 0, len(h))
	for k := range h {
		names = append(names, k)
	}
	sort.Strings(names)
	lines := make([]string, len(names))
	for i, k := range names {
		lines[i] = k + ":" + awsSpaces.ReplaceAllString(strings.TrimSpace(h[k]), " ")
	}
	signed := strings.Join(names, ";")
	canonical := strings.Join([]string{method, path, query, strings.Join(lines, "\n") + "\n", signed, sha256Hex(body)}, "\n")
	scope := date + "/" + region + "/" + service + "/aws4_request"
	toSign := strings.Join([]string{"AWS4-HMAC-SHA256", amz, scope, sha256Hex(canonical)}, "\n")
	k := hmacSHA256([]byte("AWS4"+secret), date)
	for _, part := range []string{region, service, "aws4_request"} {
		k = hmacSHA256(k, part)
	}
	out := map[string]string{}
	for n, v := range h {
		if n != "host" {
			out[n] = v
		}
	}
	out["authorization"] = "AWS4-HMAC-SHA256 Credential=" + keyID + "/" + scope + ", SignedHeaders=" + signed + ", Signature=" + hex.EncodeToString(hmacSHA256(k, toSign))
	return out
}

// ── calls ──

// What one operation asks with: the key and the region, the time its
// requests are signed for, the pause before a throttled request is tried
// again, how long one request is waited for.
type awsX struct {
	ctx    context.Context
	key    awsKey
	region string
	now    time.Time
	amz    string
	wait   time.Duration
	ms     time.Duration
}

func awsAt(ctx context.Context, k awsKey, region string, now time.Time, ms time.Duration) *awsX {
	return &awsX{ctx: ctx, key: k, region: region, now: now, amz: now.UTC().Format("20060102T150405Z"), wait: awsWait, ms: ms}
}

func (x *awsX) with(region string) *awsX {
	c := *x
	c.region = region
	return &c
}

type awsResp struct {
	status int
	body   string
	typ    string
	fail   map[string]any
}

// The kind of a refusal, from AWS's error code (the Query APIs' and the REST
// ones' <Code>, the JSON ones' __type) or, when there is none, from the
// status. Not open: OptInRequired (a region or service the account has not
// subscribed to), PendingVerification, Cost Explorer's
// DataUnavailableException (no cost data for the account yet).
var (
	awsBadKeyRe = regexp.MustCompile(`^(AuthFailure|SignatureDoesNotMatch|InvalidClientTokenId|InvalidAccessKeyId|IncompleteSignature|UnrecognizedClient|InvalidSignature)`)
	awsNoAccRe  = regexp.MustCompile(`^(UnauthorizedOperation|AccessDenied|NotAuthorized)`)
	awsSlowRe   = regexp.MustCompile(`^(RequestLimitExceeded|Throttling|LimitExceeded|SlowDown)`)
	awsShutRe   = regexp.MustCompile(`^(OptInRequired|PendingVerification|DataUnavailable)`)
)

func awsRefusal(code string, status int) string {
	switch {
	case awsBadKeyRe.MatchString(code):
		return "bad-key"
	case awsNoAccRe.MatchString(code):
		return "no-access"
	case awsSlowRe.MatchString(code):
		return "rate-limited"
	case awsShutRe.MatchString(code):
		return "not-open"
	case code != "":
		return "refused"
	case status == 401:
		return "bad-key"
	case status == 403:
		return "no-access"
	case status == 429:
		return "rate-limited"
	}
	return "refused"
}

// post: one signed request to one of AWS's own hosts, a POST of body or,
// with no body (nil), a GET of path and q.
func (x *awsX) post(host, region, service string, headers map[string]string, body *string, path string, q map[string]string) awsResp {
	get, qs, b := body == nil, cloudSearch(q), ""
	method := "POST"
	if get {
		method = "GET"
	} else {
		b = *body
	}
	hs := awsSign(x.key.id, x.key.secret, region, service, method, host, path, qs, headers, b, x.amz)
	ctx, cancel := context.WithTimeout(x.ctx, x.ms)
	defer cancel()
	u := path
	if qs != "" {
		u += "?" + qs
	}
	var rd io.Reader
	if !get {
		rd = strings.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, awsURL(host, u), rd)
	if err != nil {
		return awsResp{fail: cloudFail("unreachable")}
	}
	for k, v := range hs {
		req.Header.Set(k, v)
	}
	req.Host = host
	res, err := cloudHTTP.Do(req)
	if err != nil {
		return awsResp{fail: cloudFail("unreachable")}
	}
	defer res.Body.Close()
	// a redirect is not followed: the request is not sent on
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return awsResp{fail: cloudFail("unreachable")}
	}
	if n, e := strconv.ParseInt(res.Header.Get("content-length"), 10, 64); e == nil && n > awsBodyMax {
		return awsResp{fail: cloudFail("refused")}
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, awsBodyMax+1))
	if err != nil {
		return awsResp{fail: cloudFail("unreachable")}
	}
	t := string(raw)
	if len(raw) > awsBodyMax {
		t = ""
	}
	return awsResp{status: res.StatusCode, body: t, typ: res.Header.Get("x-amzn-errortype")}
}

// awsAPI: each Query API, the service its hosts and signatures name, and the
// version it is asked in.
var awsAPI = map[string][2]string{
	"ec2": {"ec2", "2016-11-15"}, "monitoring": {"monitoring", "2010-08-01"}, "sts": {"sts", "2011-06-15"},
	"rds": {"rds", "2014-10-31"}, "elb": {"elasticloadbalancing", "2015-12-01"}, "clb": {"elasticloadbalancing", "2012-06-01"},
}

type awsQ struct {
	doc  *axNode
	fail map[string]any
	code string
}

// query: one call of one of the Query APIs on the region's own host: the
// answer's <Action>Response element, or the refusal (code: AWS's own name for
// it, for telling one instance's refusals apart; it goes no further).
func (x *awsX) query(api, action string, params map[string]string) awsQ {
	a := awsAPI[api]
	names := make([]string, 0, len(params))
	for k := range params {
		names = append(names, k)
	}
	sort.Strings(names)
	parts := []string{"Action=" + action, "Version=" + a[1]}
	for _, k := range names {
		parts = append(parts, cloudPct(k)+"="+cloudPct(params[k]))
	}
	form := strings.Join(parts, "&")
	r := x.post(a[0]+"."+x.region+".amazonaws.com", x.region, a[0], map[string]string{"content-type": "application/x-www-form-urlencoded; charset=utf-8"}, &form, "/", nil)
	if r.fail != nil {
		return awsQ{fail: r.fail}
	}
	doc := axParse(r.body)
	if r.status >= 200 && r.status < 300 {
		if top := axKid(doc, action+"Response"); top != nil {
			return awsQ{doc: top}
		}
		return awsQ{fail: cloudFail("refused")}
	}
	code := axVal(axFind(doc, "Error"), "Code")
	return awsQ{fail: cloudFail(awsRefusal(code, r.status)), code: code}
}

// calmQ: a call AWS throttles is tried once more, after a pause.
func (x *awsX) calmQ(api, action string, params map[string]string) awsQ {
	r := x.query(api, action, params)
	if r.fail == nil || r.fail["error"] != "rate-limited" {
		return r
	}
	cloudPause(x.ctx, x.wait)
	return x.query(api, action, params)
}

func awsDecode(s string) map[string]any {
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	var j any
	if dec.Decode(&j) != nil {
		return nil
	}
	m, _ := j.(map[string]any)
	return m
}

type awsJ struct {
	data map[string]any
	fail map[string]any
	typ  string
}

// json: one call of an AWS JSON 1.1 API (target: its x-amz-target). The
// error's type is in the body ("…#AccessDeniedException") or the
// x-amzn-ErrorType header ("AccessDeniedException:…").
func (x *awsX) json(host, region, service, target string, payload any) awsJ {
	b, _ := ociJSON(payload)
	body := string(b)
	r := x.post(host, region, service, map[string]string{"content-type": "application/x-amz-json-1.1", "x-amz-target": target}, &body, "/", nil)
	if r.fail != nil {
		return awsJ{fail: r.fail}
	}
	j := awsDecode(r.body)
	if r.status >= 200 && r.status < 300 {
		if j == nil {
			return awsJ{fail: cloudFail("refused")}
		}
		return awsJ{data: j}
	}
	t, _ := j["__type"].(string)
	if t == "" {
		t = r.typ
	}
	if i := strings.LastIndex(t, "#"); i >= 0 {
		t = t[i+1:]
	}
	t = strings.SplitN(t, ":", 2)[0]
	return awsJ{fail: cloudFail(awsRefusal(t, r.status))}
}

// rest: one GET of a REST API that answers in XML (S3's, Route 53's,
// CloudFront's), which signs for us-east-1: the answer's element, named root.
// S3 takes no request without the SHA-256 of its body among the headers.
func (x *awsX) rest(host, service, path string, q map[string]string, root string) awsQ {
	var h map[string]string
	if service == "s3" {
		h = map[string]string{"x-amz-content-sha256": sha256Hex("")}
	}
	r := x.post(host, "us-east-1", service, h, nil, path, q)
	if r.fail != nil {
		return awsQ{fail: r.fail}
	}
	doc := axParse(r.body)
	if r.status >= 200 && r.status < 300 {
		if top := axKid(doc, root); top != nil {
			return awsQ{doc: top}
		}
		return awsQ{fail: cloudFail("refused")}
	}
	return awsQ{fail: cloudFail(awsRefusal(axVal(axFind(doc, "Error"), "Code"), r.status))}
}

// ── Lightsail's own calls (AWS JSON 1.1, Lightsail_20161128.<action>) ──

var (
	lsSlowRe   = regexp.MustCompile(`Throttl|TooManyRequests|RequestLimitExceeded`)
	lsBadKeyRe = regexp.MustCompile(`UnrecognizedClient|InvalidClientTokenId|InvalidSignature|IncompleteSignature|SignatureDoesNotMatch|ExpiredToken|UnauthenticatedException`)
	lsNoAccRe  = regexp.MustCompile(`AccessDenied|NotAuthorized`)
)

// lightsail: one signed call: its answer, or the refusal and AWS's own name
// for it (for telling one instance's refusals apart; it goes no further).
func (x *awsX) lightsail(action string, body map[string]any) awsJ {
	b, _ := json.Marshal(body)
	payload := string(b)
	r := x.post("lightsail."+x.region+".amazonaws.com", x.region, "lightsail", map[string]string{"content-type": "application/x-amz-json-1.1", "x-amz-target": "Lightsail_20161128." + action}, &payload, "/", nil)
	if r.fail != nil {
		// what did not come at all, as the site's fetch had it
		if r.fail["error"] == "refused" {
			return awsJ{fail: cloudFail("refused")}
		}
		return awsJ{fail: cloudFail("unreachable")}
	}
	j := awsDecode(r.body)
	if r.status == 200 && j != nil {
		return awsJ{data: j}
	}
	t, _ := j["__type"].(string)
	e := "refused"
	switch {
	case lsSlowRe.MatchString(t) || r.status == 429:
		e = "rate-limited"
	case lsBadKeyRe.MatchString(t):
		e = "bad-key"
	case lsNoAccRe.MatchString(t) || (t == "" && r.status == 403):
		e = "no-access"
	}
	return awsJ{fail: cloudFail(e), typ: t}
}

// lsCap: a summary's requests, how many it may still send and how many of
// them are for calls not made yet, which a second try leaves alone.
type lsCap struct {
	sync.Mutex
	left, due int
}

// calmLS: a call AWS throttles is tried once more, a little later, while
// the summary's requests (cap, where there is one) allow.
func (x *awsX) calmLS(action string, body map[string]any, cap *lsCap) awsJ {
	if cap != nil {
		cap.Lock()
		cap.left--
		if cap.due > 0 {
			cap.due--
		}
		cap.Unlock()
	}
	r := x.lightsail(action, body)
	if r.fail == nil || r.fail["error"] != "rate-limited" {
		return r
	}
	if cap != nil {
		cap.Lock()
		stop := cap.left <= cap.due
		if !stop {
			cap.left--
		}
		cap.Unlock()
		if stop {
			return r
		}
	}
	cloudPause(x.ctx, x.wait)
	return x.lightsail(action, body)
}

// ── what JSON the providers answer with is read as ──

func jObj(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}
func jArr(v any) []any { a, _ := v.([]any); return a }
func jStr(v any) string {
	s, _ := v.(string)
	return s
}

// jNum: a number in an answer (not a string of one), and whether it is one.
func jNum(v any) (float64, bool) {
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		return f, err == nil && !math.IsInf(f, 0)
	case float64:
		return x, !math.IsInf(x, 0) && !math.IsNaN(x)
	}
	return 0, false
}

// jFin: a number, or a string of one, 0 where it is none (fin).
func jFin(v any) float64 {
	if s, ok := v.(string); ok {
		return cloudFin(s)
	}
	f, _ := jNum(v)
	return f
}

// jPos: a number above 0, else 0 (lightsail.js num).
func jPos(v any) float64 {
	if f, ok := jNum(v); ok && f > 0 {
		return f
	}
	return 0
}

// jText: a string in an answer, shown (text); "" for anything else.
func jText(v any, n int) string { return cloudCut(jStr(v), n) }

// cloudEach: each of count through fn, no more than n at a time.
func cloudEach(n, count int, fn func(i int)) { ociEach(n, count, fn) }

// ── the regions an account has instances in ──

// those asked when the key may not list them. EC2: the regions every
// account has without turning them on. Lightsail: all it is in, the four
// that are off until turned on among them: one that is off refuses the key,
// and is passed over.
var (
	awsEC2Regions = []string{"us-east-1", "us-east-2", "us-west-1", "us-west-2", "ap-south-1", "ap-northeast-1", "ap-northeast-2", "ap-northeast-3", "ap-southeast-1", "ap-southeast-2", "ca-central-1", "eu-central-1", "eu-west-1", "eu-west-2", "eu-west-3", "eu-north-1", "sa-east-1"}
	awsLSRegions  = []string{"us-east-1", "us-east-2", "us-west-2", "ap-south-1", "ap-northeast-1", "ap-northeast-2", "ap-southeast-1", "ap-southeast-2", "ca-central-1", "eu-central-1", "eu-west-1", "eu-west-2", "eu-west-3", "eu-north-1", "sa-east-1", "ap-east-1", "ap-southeast-3", "ap-southeast-5", "eu-south-2"}
)

const (
	awsAtOnce     = 6
	awsWhereMS    = 8 * time.Second
	awsRedo       = 6
	awsRegionsMax = 40
)

// awsWhose: the account a key belongs to, as a mark made of its number, the
// same for every key of that account (STS's GetCallerIdentity, which any key
// may ask and which costs nothing).
func awsWhose(x *awsX) (string, map[string]any) {
	r := x.query("sts", "GetCallerIdentity", map[string]string{})
	if r.fail != nil {
		return "", r.fail
	}
	n := axVal(axKid(r.doc, "GetCallerIdentityResult"), "Account")
	if !awsAcctRe.MatchString(n) {
		return "", cloudFail("refused")
	}
	return sha256Hex("aws " + n)[:16], nil
}

var awsAcctRe = regexp.MustCompile(`^\d{12}$`)

type awsSvcWhere struct {
	known []string
	list  func(x *awsX) ([]string, map[string]any)
	has   func(x *awsX) (bool, map[string]any)
}

var awsAlive = []string{"pending", "running", "shutting-down", "stopping", "stopped"}

// list: the regions open to the account. has: whether one has an instance.
//
//	EC2        DescribeRegions; DescribeInstances, its first page, terminated
//	           ones left out
//	Lightsail  GetRegions; GetInstances, its first page
//
// A page with nothing on it and more after it is taken to have some.
var awsWhereSvc = map[string]awsSvcWhere{
	"ec2": {
		known: awsEC2Regions,
		list: func(x *awsX) ([]string, map[string]any) {
			r := x.query("ec2", "DescribeRegions", map[string]string{})
			if r.fail != nil {
				return nil, r.fail
			}
			out := []string{}
			for _, n := range axItems(r.doc, "regionInfo") {
				out = append(out, axVal(n, "regionName"))
			}
			return out, nil
		},
		has: func(x *awsX) (bool, map[string]any) {
			p := map[string]string{"MaxResults": "20", "Filter.1.Name": "instance-state-name"}
			for n, s := range awsAlive {
				p["Filter.1.Value."+strconv.Itoa(n+1)] = s
			}
			r := x.query("ec2", "DescribeInstances", p)
			if r.fail != nil {
				return false, r.fail
			}
			for _, v := range axItems(r.doc, "reservationSet") {
				if len(axItems(v, "instancesSet")) > 0 {
					return true, nil
				}
			}
			return axVal(r.doc, "nextToken") != "", nil
		},
	},
	"ls": {
		known: awsLSRegions,
		list: func(x *awsX) ([]string, map[string]any) {
			r := x.lightsail("GetRegions", map[string]any{})
			if r.fail != nil {
				return nil, r.fail
			}
			out := []string{}
			for _, n := range jArr(r.data["regions"]) {
				out = append(out, jStr(jObj(n)["name"]))
			}
			return out, nil
		},
		has: func(x *awsX) (bool, map[string]any) {
			r := x.lightsail("GetInstances", map[string]any{})
			if r.fail != nil {
				return false, r.fail
			}
			return len(jArr(r.data["instances"])) > 0 || jStr(r.data["nextPageToken"]) != "", nil
		},
	},
}

// awsRedoer: a throttled request is tried once more, up to six of them in all.
type awsRedoer struct {
	sync.Mutex
	n int
}

func (d *awsRedoer) take() bool {
	d.Lock()
	defer d.Unlock()
	if d.n <= 0 {
		return false
	}
	d.n--
	return true
}

func cloudUniq(l []string) []string {
	seen, out := map[string]bool{}, []string{}
	for _, s := range l {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func cloudFirst(l []string, n int) []string {
	if len(l) > n {
		return l[:n]
	}
	return l
}

var awsOff = map[string]bool{"bad-key": true, "no-access": true, "not-open": true}

// The regions with instances of one service: { ok, svc, captured_at, owner,
// regions, missed, open } or a refusal. owner: whose the key is ("" when that
// was not answered); a key that may look at no instance anywhere may read
// what else the account has, and its refusal says whose it is too. missed:
// the regions that did not answer, for the card to keep those it knew of. A
// region that refuses the key others take is off for the account, and one
// that refuses it the list is closed to it: neither is missed. open: the
// regions asked less those. known: the regions the card knew some in, asked
// too where the key may not list them.
func awsWhere(ctx context.Context, k awsKey, svc string, known []string, now time.Time) map[string]any {
	S, ok := awsWhereSvc[svc]
	if !ok {
		return cloudFail("bad-request")
	}
	redo := &awsRedoer{n: awsRedo}
	at := func(region string) *awsX { return awsAt(ctx, k, region, now, awsWhereMS) }
	type said struct {
		has  bool
		fail map[string]any
	}
	var (
		names []string
		lfail map[string]any
		owner string
		wg    sync.WaitGroup
	)
	wg.Add(2)
	go func() {
		defer wg.Done()
		x := at("us-east-1")
		names, lfail = S.list(x)
		if lfail != nil && lfail["error"] == "rate-limited" && redo.take() {
			cloudPause(ctx, x.wait)
			names, lfail = S.list(x)
		}
	}()
	go func() {
		defer wg.Done()
		x := at("us-east-1")
		w, f := awsWhose(x)
		if f != nil && f["error"] == "rate-limited" && redo.take() {
			cloudPause(ctx, x.wait)
			w, f = awsWhose(x)
		}
		if f == nil {
			owner = w
		}
	}()
	wg.Wait()
	// the key refused, or no answer: there is nothing to ask the regions
	if lfail != nil {
		if e := lfail["error"]; e == "bad-key" || e == "unreachable" || e == "rate-limited" {
			return lfail
		}
		names = nil
	}
	ok2 := []string{}
	for _, n := range cloudUniq(names) {
		if awsRegionOK(n) {
			ok2 = append(ok2, n)
		}
	}
	names = cloudFirst(ok2, awsRegionsMax)
	if len(names) == 0 {
		l := append([]string{}, S.known...)
		for _, n := range known {
			if awsRegionOK(n) {
				l = append(l, n)
			}
		}
		names = cloudFirst(cloudUniq(l), awsRegionsMax)
	}
	got := make([]said, len(names))
	cloudEach(awsAtOnce, len(names), func(i int) {
		x := at(names[i])
		h, f := S.has(x)
		if f != nil && f["error"] == "rate-limited" && redo.take() {
			cloudPause(ctx, x.wait)
			h, f = S.has(x)
		}
		got[i] = said{h, f}
	})
	var errs []map[string]any
	for _, s := range got {
		if s.fail != nil {
			errs = append(errs, s.fail)
		}
	}
	if len(errs) == len(got) && len(got) > 0 {
		f := errs[0]
		for _, e := range errs {
			if e["error"] != "bad-key" {
				f = e
				break
			}
		}
		for _, e := range errs {
			if e["error"] == "no-access" {
				f = e
				break
			}
		}
		if owner != "" && (f["error"] == "no-access" || f["error"] == "not-open") {
			return map[string]any{"ok": false, "error": f["error"], "owner": owner}
		}
		return f
	}
	regions, missed, open := []string{}, []string{}, []string{}
	for i, n := range names {
		s := got[i]
		if s.fail == nil && s.has {
			regions = append(regions, n)
		}
		if s.fail != nil && !awsOff[s.fail["error"].(string)] {
			missed = append(missed, n)
		}
		if s.fail == nil || !awsOff[s.fail["error"].(string)] {
			open = append(open, n)
		}
	}
	return map[string]any{"ok": true, "svc": svc, "captured_at": now.Unix(), "owner": owner, "regions": regions, "missed": missed, "open": open}
}

// ── the bill ──

// a service as Cost Explorer names it, as people call it: the long names
// cut to the short ones AWS uses elsewhere, and "Amazon" and "AWS" left off
var awsShort = map[string]string{
	"Amazon Elastic Compute Cloud - Compute": "EC2", "Amazon Elastic Compute Cloud": "EC2", "Amazon Simple Storage Service": "S3", "Amazon Relational Database Service": "RDS",
	"Amazon Virtual Private Cloud": "VPC", "Amazon Elastic Load Balancing": "Load balancing", "AWS Key Management Service": "KMS", "Amazon Elastic File System": "EFS",
	"Amazon Elastic Container Service": "ECS", "Amazon Elastic Container Service for Kubernetes": "EKS", "Amazon EC2 Container Registry (ECR)": "ECR",
	"Amazon Simple Notification Service": "SNS", "Amazon Simple Queue Service": "SQS", "Amazon Simple Email Service": "SES", "AmazonCloudWatch": "CloudWatch",
}
var awsBrandRe = regexp.MustCompile(`^(?:Amazon|AWS)[ -]+`)
var awsCurRe = regexp.MustCompile(`^[A-Z]{3}$`)

func awsService(s string) string {
	n := cloudCut(s, 80)
	out, ok := awsShort[n]
	if !ok {
		out = n
		if loc := awsBrandRe.FindStringIndex(n); loc != nil && loc[1] < len(n) && n[loc[1]] != ' ' && n[loc[1]] != '\t' {
			out = n[loc[1]:]
		}
	}
	if r := []rune(out); len(r) > 60 {
		out = string(r[:60])
	}
	if out == "" {
		return "—"
	}
	return out
}

type awsCost struct{ amount, last, same float64 }

// What the account has cost since the first of last month, by service:
// Cost Explorer's GetCostAndUsage, UnblendedCost, grouped by SERVICE, a day at
// a time (on ce.us-east-1.amazonaws.com). The months are UTC's; the end is
// exclusive, so tomorrow's date takes today in. An account with more than
// three pages of days is read again a month at a time, without the days;
// with pages left unread even so, it is refused rather than shown short.
func awsCosts(x *awsX) (map[string]any, map[string]any) {
	d := x.now.UTC()
	y, m, today := d.Year(), d.Month(), d.Day()
	first := time.Date(y, m, 1, 0, 0, 0, 0, time.UTC)
	before := time.Date(y, m-1, 1, 0, 0, 0, 0, time.UTC)
	end := time.Date(y, m, today+1, 0, 0, 0, 0, time.UTC)
	ask := map[string]any{
		"TimePeriod": map[string]any{"Start": before.Format("2006-01-02"), "End": end.Format("2006-01-02")}, "Granularity": "DAILY",
		"Metrics": []any{"UnblendedCost"}, "GroupBy": []any{map[string]any{"Type": "DIMENSION", "Key": "SERVICE"}},
	}
	pastDays := int(math.Round(first.Sub(before).Hours() / 24))
	var (
		by    map[string]*awsCost
		order []string
		days  []float64
		past  []float64
		cur   string
	)
	clear := func() {
		by, order, days, past, cur = map[string]*awsCost{}, nil, make([]float64, today), make([]float64, pastDays), ""
	}
	take := func(from time.Time, name string, v float64, unit string) {
		if from.Before(before) {
			return
		}
		o := by[name]
		if o == nil {
			o = &awsCost{}
			by[name] = o
			order = append(order, name)
		}
		base := before
		if !from.Before(first) {
			base = first
		}
		at := int(math.Floor(from.Sub(base).Hours() / 24))
		if cur == "" && unit != "" {
			cur = unit
		}
		if !from.Before(first) {
			o.amount += v
			if at < len(days) {
				days[at] += v
			}
		} else {
			o.last += v
			if at < today {
				o.same += v
			}
			if at < len(past) {
				past[at] += v
			}
		}
	}
	read := func(ask map[string]any, pages int) (bool, map[string]any) {
		token := ""
		for page := 0; page < pages; page++ {
			a := ask
			if token != "" {
				a = map[string]any{}
				for k, v := range ask {
					a[k] = v
				}
				a["NextPageToken"] = token
			}
			r := x.json("ce.us-east-1.amazonaws.com", "us-east-1", "ce", "AWSInsightsIndexService.GetCostAndUsage", a)
			if r.fail != nil && r.fail["error"] == "rate-limited" {
				cloudPause(x.ctx, x.wait)
				r = x.json("ce.us-east-1.amazonaws.com", "us-east-1", "ce", "AWSInsightsIndexService.GetCostAndUsage", a)
			}
			if r.fail != nil {
				return false, r.fail
			}
			for _, t := range jArr(r.data["ResultsByTime"]) {
				start := jStr(jObj(jObj(t)["TimePeriod"])["Start"])
				from, err := time.Parse("2006-01-02", start)
				if err != nil {
					continue
				}
				for _, g := range jArr(jObj(t)["Groups"]) {
					u := jObj(jObj(jObj(g)["Metrics"])["UnblendedCost"])
					if u == nil {
						continue
					}
					keys := jArr(jObj(g)["Keys"])
					name := ""
					if len(keys) > 0 {
						name = jStr(keys[0])
					}
					unit := jStr(u["Unit"])
					if !awsCurRe.MatchString(unit) {
						unit = ""
					}
					take(from, awsService(name), jFin(u["Amount"]), unit)
				}
			}
			token = jStr(r.data["NextPageToken"])
			if len(token) > 8192 {
				token = ""
			}
			if token == "" {
				return false, nil
			}
		}
		return true, nil
	}
	clear()
	daily := true
	more, fail := read(ask, 3)
	if fail == nil && more {
		clear()
		daily = false
		monthly := map[string]any{}
		for k, v := range ask {
			monthly[k] = v
		}
		monthly["Granularity"] = "MONTHLY"
		more, fail = read(monthly, 2)
	}
	if fail != nil {
		return nil, fail
	}
	if more {
		return nil, cloudFail("refused")
	}
	sum := func(f func(*awsCost) float64) float64 {
		t := 0.0
		for _, n := range order {
			t += f(by[n])
		}
		return t
	}
	if cur == "" {
		cur = "USD"
	}
	bill := map[string]any{"amount": cloudR2(sum(func(o *awsCost) float64 { return o.amount })), "currency": cur, "last": cloudR2(sum(func(o *awsCost) float64 { return o.last }))}
	if daily {
		bill["same"] = cloudR2(sum(func(o *awsCost) float64 { return o.same }))
	} else {
		bill["same"] = nil
	}
	type line struct {
		name string
		o    *awsCost
		r    float64
	}
	lines := []line{}
	for _, n := range order {
		if r := cloudR2(by[n].amount); r > 0 {
			lines = append(lines, line{n, by[n], r})
		}
	}
	sort.SliceStable(lines, func(i, j int) bool { return lines[i].r > lines[j].r })
	top := []any{}
	for i, l := range lines {
		if i >= 14 {
			break
		}
		t := map[string]any{"name": l.name, "amount": l.r, "last": cloudR2(l.o.last)}
		if daily {
			t["same"] = cloudR2(l.o.same)
		} else {
			t["same"] = nil
		}
		top = append(top, t)
	}
	bill["top"] = top
	if daily {
		dd, pp := make([]float64, len(days)), make([]float64, len(past))
		for i, v := range days {
			dd[i] = cloudR4(v)
		}
		for i, v := range past {
			pp[i] = cloudR4(v)
		}
		bill["days"], bill["before"] = dd, pp
	}
	return bill, nil
}

// { ok, captured_at, year, month, owner, bill } or, where the key may not
// read it or the account has no cost data yet, { ok, …, bill_error }. A key
// AWS does not take, or no answer, is a refusal. Whose the key is is asked
// first: not names the accounts whose bill the card has, and a key of one of
// them reads nothing, as it would be charged for and counted twice
// ({ ok, …, same: true }).
func awsBill(ctx context.Context, k awsKey, not []string, now time.Time) map[string]any {
	x := awsAt(ctx, k, "us-east-1", now, awsCallMS)
	owner, f := awsWhose(x)
	if f != nil && f["error"] == "rate-limited" {
		cloudPause(ctx, x.wait)
		owner, f = awsWhose(x)
	}
	if f != nil {
		return f
	}
	d := now.UTC()
	out := map[string]any{"ok": true, "captured_at": now.Unix(), "year": d.Year(), "month": int(d.Month()), "owner": owner}
	for _, n := range not {
		if n == owner {
			out["same"] = true
			return out
		}
	}
	bill, fail := awsCosts(x)
	switch {
	case fail == nil:
		out["bill"] = bill
	case fail["error"] == "no-access" || fail["error"] == "not-open" || fail["error"] == "refused":
		out["bill_error"] = fail["error"]
	default:
		return fail
	}
	return out
}

// awsBytes is a body for the tests to compare: JSON as the site wrote it.
func awsBytes(v any) []byte {
	b, _ := ociJSON(v)
	return bytes.TrimSpace(b)
}
