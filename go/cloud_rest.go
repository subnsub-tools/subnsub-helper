package main

// ── what the providers of phase three share ──
//
// Vultr takes a bearer token and answers JSON (cloud_vul.go); Google Cloud
// and Azure buy a bearer token with the key first (cloud_gcp.go,
// cloud_az.go). DigitalOcean, Linode and Hetzner were served beside them
// until 2026-12-30. Each is a port of the site's library of the
// same provider (functions/_lib/<provider>.js until 2026-12-14), answering
// in the same shapes: what tells one refusal from another is each
// provider's own, and stays in its file. What they share is here: one
// request, and the few readings of JavaScript's ways the ports keep. The
// usage cards' providers, Cloudflare, AI spend's two and GitHub
// (cloud_cf.go, cloud_ai.go, cloud_gh.go), use the same.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	cloudHourMS = 3600000
	cloudDayMS  = 86400000
)

// restCallMS: one request, as the libraries' CALL_TIMEOUT_MS; restLongMS:
// one of a usage card's, whose provider adds a month up before it answers
// (cloudHTTP waits no longer).
const (
	restCallMS = 15 * time.Second
	restLongMS = 20 * time.Second
)

// restWait: the pause before a throttled request is tried again; restURL:
// where a request goes (url is the provider's own); restNow: the time a
// reading is of. The tests set each.
var (
	restWait = 900 * time.Millisecond
	restURL  = func(url string) string { return url }
	restNow  = time.Now
)

// restRes: one answer: its status (0 where none came, or a redirect, which
// is not followed), its headers, and its body read as JSON.parse reads it
// (nil where there was none, or it was not JSON).
type restRes struct {
	status int
	head   http.Header
	j      any
	raw    []byte
}

// restBodyMax: the most of one answer read. A page of Compute Engine's
// instances (500, each with its metadata) can run to several MiB.
const restBodyMax = 32 << 20

// restDo sends one request. body, where not nil, goes as JSON; skip204: an
// answer of 204 is not read (it has no body).
func restDo(ctx context.Context, method, url string, head map[string]string, body any, raw string, skip204 bool) restRes {
	return restDoIn(ctx, restCallMS, restBodyMax, method, url, head, body, raw, skip204)
}

// restDoIn: restDo, waiting wait for the answer and reading at most most of
// it.
func restDoIn(ctx context.Context, wait time.Duration, most int64, method, url string, head map[string]string, body any, raw string, skip204 bool) restRes {
	var rd io.Reader
	if body != nil {
		b, err := ociJSON(body)
		if err != nil {
			return restRes{}
		}
		rd = bytes.NewReader(b)
	} else if raw != "" {
		rd = strings.NewReader(raw)
	}
	c, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	req, err := http.NewRequestWithContext(c, method, restURL(url), rd)
	if err != nil {
		return restRes{}
	}
	for k, v := range head {
		req.Header.Set(k, v)
	}
	if body != nil {
		req.Header.Set("content-type", "application/json")
	}
	res, err := cloudHTTP.Do(req)
	if err != nil {
		return restRes{}
	}
	defer res.Body.Close()
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return restRes{}
	}
	if skip204 && res.StatusCode == 204 {
		return restRes{status: 204, head: res.Header}
	}
	// an answer not read whole (cut off, or past most) is none at all:
	// never a short list taken for the whole of one
	b, err := io.ReadAll(io.LimitReader(res.Body, most+1))
	if err != nil || int64(len(b)) > most {
		return restRes{}
	}
	return restRes{status: res.StatusCode, head: res.Header, j: alyJSON(b), raw: b}
}

// restBearer: the headers of a call with a token.
func restBearer(token string) map[string]string {
	return map[string]string{"authorization": "Bearer " + token, "accept": "application/json"}
}

// ── JavaScript's ways, as the libraries had them ──

// jsStringify: JSON.stringify of strings, numbers, booleans, null and lists
// of them, as a mark is hashed from.
func jsStringify(v any) string {
	var b strings.Builder
	jsWrite(&b, v)
	return b.String()
}

func jsWrite(b *strings.Builder, v any) {
	switch x := v.(type) {
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			jsWrite(b, e)
		}
		b.WriteByte(']')
	case []string:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			jsString(b, e)
		}
		b.WriteByte(']')
	case string:
		jsString(b, x)
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case int:
		b.WriteString(strconv.Itoa(x))
	case float64:
		b.WriteString(jsNum(x))
	case json.Number:
		f, _ := jNum(x)
		b.WriteString(jsNum(f))
	default:
		b.WriteString("null")
	}
}

// jsEnc: encodeURIComponent; ok false where s is not text (JavaScript throws
// on half a character).
func jsEnc(s string) (string, bool) {
	if !utf8.ValidString(s) {
		return "", false
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || strings.IndexByte("-_.!~*'()", c) >= 0 {
			b.WriteByte(c)
		} else {
			b.WriteString("%" + strings.ToUpper(strconv.FormatInt(int64(c)|0x100, 16)[1:]))
		}
	}
	return b.String(), true
}

// jsEncOf: encodeURIComponent where s is surely text.
func jsEncOf(s string) string { e, _ := jsEnc(s); return e }

// jsIsNum: a number that is finite (typeof v === "number"), JSON's numbers.
func jsIsNum(v any) bool { _, ok := jNum(v); return ok }

// jsTrue: what JavaScript takes as true, an object or a list among it.
func jsTrue(v any) bool { return alTruthy(v) }

// jsObjAt: v where it is an object or a list (v && typeof v === "object"),
// else nil: a list names none of an object's fields.
func jsObjAt(v any) any {
	if jsObjLike(v) {
		return v
	}
	return nil
}

// jsObjLike: typeof v === "object" and v is not null: an object or a list.
func jsObjLike(v any) bool {
	switch v.(type) {
	case map[string]any, []any:
		return true
	}
	return false
}

// cloudProtoWord: a protocol the card has no word of its own for: its name,
// lower case, or p and its number.
var (
	cloudProtoNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,15}$`)
	cloudProtoNumRe  = regexp.MustCompile(`^\d{1,3}$`)
)

func cloudProtoWord(s string) string {
	switch {
	case cloudProtoNameRe.MatchString(s):
		return s
	case cloudProtoNumRe.MatchString(s):
		return "p" + s
	}
	return "other"
}

// cloudSig: what an allowing rule from an address block lets in, whatever
// way its ports were written: every port is every port.
func cloudSig(proto string, from, to any, src string) string {
	f, fok := from.(int)
	t, _ := to.(int)
	if !fok || (f <= 1 && t >= 65535) {
		return proto + "|*|" + src
	}
	return proto + "|" + strconv.Itoa(f) + "-" + strconv.Itoa(t) + "|" + src
}

// cloudCIDR46: an address block as cloudCIDR writes it, and an IPv6 one may end in an IPv4 address (::ffff:192.0.2.1),
// which is two groups.
var (
	cloud4in6Re  = regexp.MustCompile(`^([0-9a-f:.]+)(?:/(\d{1,3}))?$`)
	cloud4tailRe = regexp.MustCompile(`^(.*:)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$`)
)

func cloudCIDR46(s string) string {
	t := strings.ToLower(strings.TrimSpace(s))
	if ec2V4Re.MatchString(t) {
		return cloudCIDR(t)
	}
	m := cloud4in6Re.FindStringSubmatch(t)
	if m == nil || !strings.Contains(m[1], ":") {
		return ""
	}
	a := m[1]
	if q := cloud4tailRe.FindStringSubmatch(a); q != nil {
		var b [4]int
		for i := range b {
			b[i], _ = strconv.Atoi(q[i+2])
			if b[i] > 255 {
				return ""
			}
		}
		a = q[1] + strconv.FormatInt(int64(b[0]<<8|b[1]), 16) + ":" + strconv.FormatInt(int64(b[2]<<8|b[3]), 16)
	}
	if m[2] != "" {
		a += "/" + m[2]
	}
	return cloudCIDR(a)
}

// cloudMonth: the start of now's calendar month (UTC) in milliseconds, and
// its days.
func cloudMonth(now time.Time) (int64, int) {
	u := now.UTC()
	start := time.Date(u.Year(), u.Month(), 1, 0, 0, 0, 0, time.UTC)
	next := start.AddDate(0, 1, 0)
	return start.UnixMilli(), int(next.Sub(start).Hours()/24 + 0.5)
}

// cloudDays: n days with no reading (null each).
func cloudDays(n int) []any { return make([]any, n) }

// cloudSumDays: what the days add up to, nil where none has a reading.
func cloudSumDays(days []any) any {
	some := false
	sum := 0.0
	for _, v := range days {
		if f, ok := v.(float64); ok {
			some = true
			sum += f
		}
	}
	if !some {
		return nil
	}
	return sum
}

// cloudNoMail: a name shown on a card, never an address.
func cloudNoMail(s string) string {
	if strings.Contains(s, "@") {
		return ""
	}
	return s
}

// cloudTok: a token's last four characters, which name it on its card.
func cloudTok(s string) string {
	if len(s) <= 4 {
		return s
	}
	return s[len(s)-4:]
}

// jsText: a provider's string as the usage cards' libraries cleaned it:
// control characters and angle brackets made spaces, trimmed, then at most n
// characters as JavaScript counts them; "" for anything else.
func jsText(v any, n int) string {
	s, _ := v.(string)
	return cloudSlice16(jsTrim(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '<' || r == '>' {
			return ' '
		}
		return r
	}, s)), n)
}

// jsAmount: Number(v) of a number or a string of one; 0 where it is neither,
// or not above 0.
func jsAmount(v any) float64 {
	f, ok := jNum(v)
	if s, is := v.(string); is {
		f, ok = jsNumber(s)
	}
	if !ok || !(f > 0) {
		return 0
	}
	return f
}

// cloudOnlyKey: the Check of a provider that keeps one key for each who: a
// token of the shape re, its last four characters naming it on the card. who
// is the account, so another token takes the place of the one kept.
func cloudOnlyKey(f map[string]string, re *regexp.Regexp, who string) (map[string]string, string, string) {
	clean, _, why := cloudTokCheck(f, re)
	if why != "" {
		return nil, "", why
	}
	return clean, who, ""
}

// cloudScrub: an answer with the key taken out wherever a provider's own
// words quoted it.
func cloudScrub(out map[string]any, secret string) map[string]any {
	b, err := ociJSON(out)
	if err != nil || len(secret) < 8 || !bytes.Contains(b, []byte(secret)) {
		return out
	}
	m, _ := alyJSON(bytes.ReplaceAll(b, []byte(secret), []byte("\u2026"))).(map[string]any)
	if m == nil {
		return cloudFail("refused")
	}
	return m
}

// cloudHas: v is among l.
func cloudHas(l []string, v string) bool {
	for _, s := range l {
		if s == v {
			return true
		}
	}
	return false
}

// jsKeysOf: the names of the object at path in raw, in the order
// Object.keys gives them (those that are array indexes first, by their
// numbers, then the rest as they were written); nil where there is no
// object there. A provider's labels and tags are shown in this order.
func jsKeysOf(raw []byte, path ...string) []string {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	keys := jsKeysWalk(dec, path)
	if keys == nil {
		return nil
	}
	idx, rest := []string{}, []string{}
	seen := map[string]bool{}
	for _, k := range keys {
		if seen[k] {
			continue
		}
		seen[k] = true
		if n, err := strconv.ParseUint(k, 10, 32); err == nil && n < 4294967295 && strconv.FormatUint(n, 10) == k {
			idx = append(idx, k)
		} else {
			rest = append(rest, k)
		}
	}
	sort.Slice(idx, func(a, b int) bool {
		x, _ := strconv.ParseUint(idx[a], 10, 32)
		y, _ := strconv.ParseUint(idx[b], 10, 32)
		return x < y
	})
	return append(idx, rest...)
}

func jsKeysWalk(dec *json.Decoder, path []string) []string {
	t, err := dec.Token()
	if err != nil || t != json.Delim('{') {
		return nil
	}
	var found []string
	keys := []string{}
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return nil
		}
		k, _ := kt.(string)
		if len(path) > 0 && k == path[0] {
			// the last of a name written twice is the one JSON.parse keeps
			var v json.RawMessage
			if dec.Decode(&v) != nil {
				return nil
			}
			d2 := json.NewDecoder(bytes.NewReader(v))
			d2.UseNumber()
			found = jsKeysWalk(d2, path[1:])
			continue
		}
		keys = append(keys, k)
		var skip json.RawMessage
		if dec.Decode(&skip) != nil {
			return nil
		}
	}
	if len(path) > 0 {
		return found
	}
	return keys
}

// cloudCut16: a note as a provider keeps it: no control characters, at most
// n characters as JavaScript counts them (a character past U+FFFF is two),
// no half of a pair cut off.
func cloudCut16(s string, n int) string {
	t := jsTrim(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || r == '<' || r == '>' {
			return ' '
		}
		return r
	}, s))
	units, cut := 0, -1
	for i, r := range t {
		w := 1
		if r > 0xffff {
			w = 2
		}
		if units+w > n {
			cut = i
			break
		}
		units += w
	}
	if cut < 0 {
		return t
	}
	return jsTrim(t[:cut])
}

// jsTrim: String.prototype.trim: JavaScript's white space and line ends
// (U+FEFF among them, U+0085 not).
func jsTrim(s string) string {
	return strings.TrimFunc(s, func(r rune) bool { return r != 0x85 && (unicode.IsSpace(r) || r == 0xfeff) })
}

// cloudZ: a number as JavaScript's v || 0 leaves it: no negative zero.
func cloudZ(v float64) float64 {
	if v == 0 || math.IsNaN(v) {
		return 0
	}
	return v
}

// cloudPlainZero: an answer with every negative zero made zero, as
// JSON.stringify wrote the site's answers (encoding/json writes -0).
func cloudPlainZero(v any) any {
	switch x := v.(type) {
	case float64:
		if x == 0 {
			return 0.0
		}
	case map[string]any:
		for k, e := range x {
			x[k] = cloudPlainZero(e)
		}
	case []any:
		for i, e := range x {
			x[i] = cloudPlainZero(e)
		}
	case []map[string]any:
		for _, e := range x {
			cloudPlainZero(e)
		}
	case []float64:
		for i, e := range x {
			if e == 0 {
				x[i] = 0
			}
		}
	}
	return v
}

// jsParseFloat: parseFloat(s), and whether it is a finite number.
func jsParseFloat(s string) (float64, bool) {
	m := jsFloatRe.FindString(strings.TrimLeftFunc(s, func(r rune) bool { return r != 0x85 && (unicode.IsSpace(r) || r == 0xfeff) }))
	if m == "" {
		return 0, false
	}
	f, err := strconv.ParseFloat(m, 64)
	if err != nil && !strings.Contains(err.Error(), "range") {
		return 0, false
	}
	return f, !math.IsInf(f, 0) && !math.IsNaN(f)
}

// jsWS: the characters JavaScript's \s and trim take as white space, for a
// regexp's class.
const jsWS = `\t\n\v\f\r \x{a0}\x{1680}\x{2000}-\x{200a}\x{2028}\x{2029}\x{202f}\x{205f}\x{3000}\x{feff}`

// jsLen: s.length, as JavaScript counts characters (one past U+FFFF is
// two).
func jsLen(s string) int {
	n := 0
	for _, r := range s {
		n++
		if r > 0xffff {
			n++
		}
	}
	return n
}

var (
	jsDecRe = regexp.MustCompile(`^[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?$`)
	jsHexRe = regexp.MustCompile(`^0[xX][0-9a-fA-F]+$|^0[oO][0-7]+$|^0[bB][01]+$`)
)

// jsNumber: Number(s) of a string, and whether it is a finite number.
func jsNumber(s string) (float64, bool) {
	t := jsTrim(s)
	if t == "" {
		return 0, true
	}
	if jsDecRe.MatchString(t) {
		f, err := strconv.ParseFloat(t, 64)
		if err != nil && !strings.Contains(err.Error(), "range") {
			return 0, false
		}
		return f, !math.IsInf(f, 0)
	}
	if jsHexRe.MatchString(t) {
		base := map[byte]int{'x': 16, 'X': 16, 'o': 8, 'O': 8, 'b': 2, 'B': 2}[t[1]]
		f := 0.0
		for _, c := range t[2:] {
			d, _ := strconv.ParseInt(string(c), 16, 8)
			f = f*float64(base) + float64(d)
		}
		return f, !math.IsInf(f, 0)
	}
	return 0, false
}

// cloudSlice16: s.slice(0, n) as JavaScript counts characters (one past
// U+FFFF is two), never half of one.
func cloudSlice16(s string, n int) string {
	units := 0
	for i, r := range s {
		w := 1
		if r > 0xffff {
			w = 2
		}
		if units+w > n {
			return s[:i]
		}
		units += w
	}
	return s
}

// cloudISOs: a moment in seconds as ISO 8601 writes it, in UTC.
func cloudISOs(sec int64) string { return time.Unix(sec, 0).UTC().Format("2006-01-02T15:04:05Z") }
