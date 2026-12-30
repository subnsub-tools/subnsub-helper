package main

// ── what a provider answered, field by field ──
//
// A card shows what its reading was made for, and a provider's answers hold
// more than that. The Dashboard has to be able to show all of it (the owner,
// 2026-12-30), so a reading asked with raw keeps every answer it gets on the
// way and gives those back in place of the card's: each request by the name
// the provider has for it, each field by its own name, in the provider's own
// order. Nothing is asked for that the card does not ask for.
//
// The answers are taken under cloudHTTP, the one client every request to a
// provider goes out on (cloudTap), so a provider added later is in it
// without a word here, and a field a provider adds shows up by itself.
//
// What is left out: whatever a field's name or its shape says is a secret (a
// password, a token, a key, a startup script, an instance's own metadata, a
// signed link), said by its name and no value; anything with a part of the
// key itself in it; the answers that hand out a token; and a refusal's text,
// of which only the status is told, as everywhere here. What is empty is not
// listed.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	// cloudRawBody: the most of one answer kept to be read here; one longer
	// is told by its status alone.
	cloudRawBody = 8 << 20
	// cloudRawAll: what a reading gives back in all, under the frame's
	// ceiling (transport TypeCloud, 960 KiB); cloudRawOne: of one answer.
	cloudRawAll = 800 << 10
	cloudRawOne = 400 << 10
	// cloudRawAsks: the requests of one reading told.
	cloudRawAsks = 400
	// cloudRawItems: the things of one list told; the rest are counted.
	cloudRawItems = 1000
	// cloudRawText: a value's length, in characters.
	cloudRawText = 300
	// cloudRawDeep: JSON written as text inside JSON written as text, and so
	// on, is read this far down.
	cloudRawDeep = 3
	// cloudRawInnerMax: the longest of such texts read.
	cloudRawInnerMax = 1 << 20
)

var (
	// a field's name, in lower case with nothing but letters and digits in
	// it, that holds a secret. A plural (prompt_tokens, HttpTokens) is a
	// count or a setting.
	cloudRawSecretRe = regexp.MustCompile(`passw|passphrase|secret|credential|privatekey|accesskey$|apikey|userdata|customdata|script$|commandtoexecute|protectedsettings|connectionstring|cookie|kubeconfig|clientkeydata|clientcertificate|token$|^kvm$|^authorization$|^headervalue$`)
	// where a list goes on: of no use to anyone reading it
	cloudRawPageRe = regexp.MustCompile(`^(?:next|prev|previous|last|first|continuation)(?:page)?(?:token|marker|cursor)$|^(?:page)?(?:marker|cursor)$|^pagetoken$`)
	// a link that opens by what is in it
	cloudRawSignedRe = regexp.MustCompile(`(?i)[?&](?:sig|signature|token|x-amz-signature|x-goog-signature|x-amz-security-token)=`)
	// one of the items of Google Cloud's metadata
	cloudRawItemRe = regexp.MustCompile(`(?i)metadata\.items\[\d+\]$`)
	// a name kept as one field, and its value as another beside it
	cloudRawPairs = map[string]string{"key": "value", "name": "value", "tagkey": "tagvalue", "headername": "headervalue"}
)

type cloudRawKey struct{}

// cloudRaw is what one reading's answers are kept in.
type cloudRaw struct {
	mu   sync.Mutex
	hide []string
	asks []*cloudRawAsk
	// left: requests past cloudRawAsks
	left int
}

// cloudRawAsk is one request and what came back.
type cloudRawAsk struct {
	name, host, of string
	status         int
	rows           []cloudRawRow
	left, size     int
	// cut: an answer that could not be read here, too long or in no form
	// this knows; how much it held is not known.
	cut bool
}

// cloudRawRow is a field: hid, its value is not told.
type cloudRawRow struct {
	path, val string
	hid       bool
}

// cloudTap is cloudHTTP's transport: as Go's own, and where the request is
// of a reading asked with raw, what comes back is kept as it is read.
type cloudTap struct{}

func (cloudTap) RoundTrip(req *http.Request) (*http.Response, error) {
	w, _ := req.Context().Value(cloudRawKey{}).(*cloudRaw)
	if w == nil || cloudRawSkips(req) {
		return http.DefaultTransport.RoundTrip(req)
	}
	a := w.ask(req)
	res, err := http.DefaultTransport.RoundTrip(req)
	if a == nil || err != nil {
		return res, err
	}
	w.mu.Lock()
	a.status = res.StatusCode
	w.mu.Unlock()
	if res.StatusCode >= 200 && res.StatusCode < 300 {
		res.Body = &cloudRawTee{ReadCloser: res.Body, w: w, a: a}
	}
	return res, nil
}

// cloudRawSkips: the hosts that only hand out a token (Azure's and Google
// Cloud's), and the registry of registries (every domain ending there is),
// which no provider gave.
func cloudRawSkips(req *http.Request) bool {
	switch cloudRawHost(req) {
	case "login.microsoftonline.com", "oauth2.googleapis.com", "data.iana.org":
		return true
	}
	return false
}

// ask: a request going out, in its turn; nil past the most that are told.
func (w *cloudRaw) ask(req *http.Request) *cloudRawAsk {
	a := &cloudRawAsk{host: cloudRawHost(req)}
	a.name, a.of = cloudRawName(req)
	if w.holds(a.of) {
		a.of = ""
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.asks) >= cloudRawAsks {
		w.left++
		return nil
	}
	w.asks = append(w.asks, a)
	return a
}

// cloudRawHost: whom a request is for (a signed one names it apart from its
// address).
func cloudRawHost(req *http.Request) string {
	h := req.Host
	if h == "" {
		h = req.URL.Host
	}
	if i := strings.LastIndexByte(h, ':'); i > 0 {
		h = h[:i]
	}
	return h
}

// holds: s has a part of the key in it.
func (w *cloudRaw) holds(s string) bool {
	for _, h := range w.hide {
		if strings.Contains(s, h) {
			return true
		}
	}
	return false
}

// cloudRawName: a request by the name its provider has for it (AWS's and
// Alibaba Cloud's actions; else its method and path), and what it was of.
func cloudRawName(req *http.Request) (name, of string) {
	body := ""
	if req.GetBody != nil {
		if r, err := req.GetBody(); err == nil {
			b, _ := io.ReadAll(io.LimitReader(r, 4096))
			r.Close()
			body = string(b)
		}
	}
	query := func(s string, less ...string) string {
		v, err := url.ParseQuery(s)
		if err != nil {
			return ""
		}
		for _, k := range less {
			v.Del(k)
		}
		out := []string{}
		for k, l := range v {
			if !cloudRawSecretRe.MatchString(cloudRawPlain(k)) && !cloudRawPageRe.MatchString(cloudRawPlain(k)) {
				out = append(out, k+"="+strings.Join(l, ","))
			}
		}
		sort.Strings(out)
		return cloudRawCut(strings.Join(out, " · "))
	}
	if t := req.Header.Get("x-amz-target"); t != "" {
		return t[strings.LastIndexByte(t, '.')+1:], cloudRawAsked(body)
	}
	if t := req.Header.Get("x-acs-action"); t != "" {
		return t, query(req.URL.RawQuery)
	}
	if strings.HasPrefix(req.Header.Get("content-type"), "application/x-www-form-urlencoded") {
		if v, err := url.ParseQuery(body); err == nil && v.Get("Action") != "" {
			return v.Get("Action"), query(body, "Action", "Version")
		}
	}
	of = query(req.URL.RawQuery)
	// what is measured, where the body asks for that (Oracle Cloud's metrics)
	var m struct{ Namespace, Query string }
	if json.Unmarshal([]byte(body), &m) == nil && m.Namespace != "" && m.Query != "" {
		of = cloudRawCut(m.Query)
	}
	return req.Method + " " + req.URL.Path, of
}

// cloudRawAsked: what a request in JSON asks for, a field at a time, by the
// rules an answer is told by: no secret, and not where a list goes on from.
func cloudRawAsked(body string) string {
	n := cloudRawRead([]byte(body))
	if n == nil {
		return ""
	}
	f := &cloudRawFlat{w: &cloudRaw{}}
	f.walk(n, "", false)
	out := []string{}
	for _, r := range f.rows {
		if !r.hid {
			out = append(out, r.path+"="+r.val)
		}
	}
	return cloudRawCut(strings.Join(out, " · "))
}

// cloudRawTee keeps an answer as its reader reads it, and reads the fields
// out of it when that is done.
type cloudRawTee struct {
	io.ReadCloser
	w    *cloudRaw
	a    *cloudRawAsk
	b    bytes.Buffer
	over bool
	once sync.Once
}

func (t *cloudRawTee) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	if n > 0 && !t.over {
		if t.b.Len()+n > cloudRawBody {
			t.over = true
			t.b = bytes.Buffer{}
		} else {
			t.b.Write(p[:n])
		}
	}
	return n, err
}

func (t *cloudRawTee) Close() error {
	err := t.ReadCloser.Close()
	t.once.Do(func() {
		n := cloudRawRead(t.b.Bytes())
		f := &cloudRawFlat{w: t.w}
		if n != nil {
			f.walk(n, "", false)
		}
		cut := t.over || (n == nil && len(bytes.TrimSpace(t.b.Bytes())) > 0)
		t.b = bytes.Buffer{}
		t.w.mu.Lock()
		t.a.rows, t.a.left, t.a.size, t.a.cut = f.rows, f.left, f.size, cut
		t.w.mu.Unlock()
	})
	return err
}

// cloudRawNode is a piece of an answer, JSON's or XML's, in the order it was
// written: a list (its things have no names), a thing with fields, or a
// value.
type cloudRawNode struct {
	name       string
	list, leaf bool
	val        string
	kids       []*cloudRawNode
}

// cloudRawRead: an answer as a tree; nil where it is neither JSON nor XML.
func cloudRawRead(b []byte) *cloudRawNode {
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return nil
	}
	if b[0] == '<' {
		if r := axParse(string(b)); r != nil {
			// the root's one element is the answer itself
			if len(r.k) == 1 {
				r = r.k[0]
			}
			return cloudRawXML(r)
		}
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	n, ok := cloudRawJSON(dec, 0)
	if !ok {
		return nil
	}
	return n
}

func cloudRawJSON(dec *json.Decoder, deep int) (*cloudRawNode, bool) {
	t, err := dec.Token()
	if err != nil || deep > 60 {
		return nil, false
	}
	switch v := t.(type) {
	case json.Delim:
		n := &cloudRawNode{list: v == '['}
		for dec.More() {
			name := ""
			if !n.list {
				k, err := dec.Token()
				if err != nil {
					return nil, false
				}
				name, _ = k.(string)
			}
			c, ok := cloudRawJSON(dec, deep+1)
			if !ok {
				return nil, false
			}
			c.name = name
			n.kids = append(n.kids, c)
		}
		_, err := dec.Token()
		return n, err == nil
	case string:
		return &cloudRawNode{leaf: true, val: v}, true
	case json.Number:
		return &cloudRawNode{leaf: true, val: v.String()}, true
	case bool:
		return &cloudRawNode{leaf: true, val: strconv.FormatBool(v)}, true
	}
	return &cloudRawNode{leaf: true}, true
}

// cloudRawWrapped: s may be a list or a thing with fields, written as JSON.
func cloudRawWrapped(s string) bool {
	s = strings.TrimSpace(s)
	return len(s) > 1 && (s[0] == '{' && s[len(s)-1] == '}' || s[0] == '[' && s[len(s)-1] == ']')
}

// cloudRawInner: a text that is itself JSON (Alibaba Cloud's Datapoints), as
// a tree: what it holds is told, and hidden, field by field. is: it is JSON;
// with no tree, too long or too deep to be read here.
func cloudRawInner(s string) (n *cloudRawNode, is bool) {
	if !json.Valid([]byte(s)) {
		return nil, false
	}
	if len(s) > cloudRawInnerMax {
		return nil, true
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	if n, ok := cloudRawJSON(dec, 0); ok {
		return n, true
	}
	return nil, true
}

// cloudRawXML: an element whose children all go by one name that is only a
// list's (EC2's item, the Query APIs' member) is the list itself; children
// of one name among others are a list of that name.
func cloudRawXML(x *axNode) *cloudRawNode {
	n := &cloudRawNode{name: x.n}
	if len(x.k) == 0 {
		n.leaf, n.val = true, strings.TrimSpace(x.t)
		return n
	}
	many := map[string]int{}
	for _, c := range x.k {
		many[c.n]++
	}
	if len(many) == 1 && (x.k[0].n == "item" || x.k[0].n == "member" || len(x.k) > 1) {
		n.list = true
		for _, c := range x.k {
			k := cloudRawXML(c)
			k.name = ""
			n.kids = append(n.kids, k)
		}
		return n
	}
	lists := map[string]*cloudRawNode{}
	for _, c := range x.k {
		k := cloudRawXML(c)
		if many[c.n] == 1 {
			n.kids = append(n.kids, k)
			continue
		}
		l := lists[c.n]
		if l == nil {
			l = &cloudRawNode{name: c.n, list: true}
			lists[c.n] = l
			n.kids = append(n.kids, l)
		}
		k.name = ""
		l.kids = append(l.kids, k)
	}
	return n
}

// cloudRawFlat: a tree as rows, each field under the names it is in.
type cloudRawFlat struct {
	w          *cloudRaw
	rows       []cloudRawRow
	left, size int
	// in: how many texts that are JSON themselves this is inside of
	in int
}

// shut: s holds what is not told, wherever it stands: a key kept here, a link
// that opens by what is in it, a private key.
func (f *cloudRawFlat) shut(s string) bool {
	return f.w.holds(s) || cloudRawSignedRe.MatchString(s) || strings.Contains(s, "PRIVATE KEY-----")
}

func (f *cloudRawFlat) put(path, val string, hid bool) {
	if val == "" && !hid {
		return
	}
	hid = hid || f.shut(val)
	if hid {
		val = ""
	}
	r := cloudRawRow{cloudRawCut(path), cloudRawCut(val), hid}
	n := cloudRawCost(r.path) + cloudRawCost(r.val) + 12
	if f.size+n > cloudRawOne {
		f.left++
		return
	}
	f.size += n
	f.rows = append(f.rows, r)
}

// walk: n, which goes by path. meta: it is in an instance's metadata, whose
// values are its owner's own to tell.
func (f *cloudRawFlat) walk(n *cloudRawNode, path string, meta bool) {
	if n.leaf {
		if !meta && cloudRawWrapped(n.val) {
			if in, is := cloudRawInner(n.val); is {
				if in == nil || f.in >= cloudRawDeep {
					// what it holds was not looked at name by name
					f.put(path, "", true)
					return
				}
				f.in++
				f.walk(in, path, false)
				f.in--
				return
			}
		}
		f.put(path, n.val, false)
		return
	}
	if n.list {
		plain := true
		for _, k := range n.kids {
			plain = plain && k.leaf && (meta || !cloudRawWrapped(k.val))
		}
		if plain {
			vals := []string{}
			for _, k := range n.kids {
				if k.val != "" {
					vals = append(vals, k.val)
				}
			}
			f.put(path, strings.Join(vals, ", "), meta && len(vals) > 0)
			return
		}
		for i, k := range n.kids {
			if i >= cloudRawItems {
				f.left += cloudRawCount(k)
				continue
			}
			if meta && k.leaf {
				if k.val != "" {
					f.put(path+"["+strconv.Itoa(i)+"]", "", true)
				}
				continue
			}
			f.walk(k, path+"["+strconv.Itoa(i)+"]", meta)
		}
		return
	}
	// pair: the field that holds the value of what another names as a secret.
	// ext: a virtual machine's extension, whose settings may hold a script.
	// metric: a metric, whose metadata is what it measures (Oracle Cloud's).
	has, pair := map[string]string{}, map[string]bool{}
	for _, k := range n.kids {
		l := cloudRawPlain(k.name)
		has[l] = k.val
		if v := cloudRawPairs[l]; v != "" && k.leaf && cloudRawSecretRe.MatchString(cloudRawPlain(k.val)) {
			pair[v] = true
		}
	}
	_, ext := has["typehandlerversion"]
	_, metric := has["aggregateddatapoints"]
	for _, k := range n.kids {
		l := cloudRawPlain(k.name)
		if cloudRawPageRe.MatchString(l) {
			continue
		}
		if f.shut(k.name) {
			// a map whose names are such themselves
			f.put(strings.TrimPrefix(path+".…", "."), "", true)
			continue
		}
		at := k.name
		if path != "" {
			at = path + "." + k.name
		}
		in := meta || ((l == "metadata" || l == "extendedmetadata") && !metric)
		secret := cloudRawSecretRe.MatchString(l) || pair[l] || (ext && l == "settings") || (in && k.leaf && !cloudRawMetaTold(l, path, has))
		if secret {
			if cloudRawCount(k) > 0 {
				f.put(at, "", true)
			}
			continue
		}
		f.walk(k, at, in)
	}
}

// cloudRawMetaTold: what is told of an instance's metadata. An owner may name
// a value there anything, so a name is told only where the provider's own
// form has it: the names of Google Cloud's items, that list's own two fields,
// and the public keys that may sign in (Oracle Cloud's).
func cloudRawMetaTold(l, path string, has map[string]string) bool {
	switch l {
	case "key":
		_, ok := has["value"]
		return ok && cloudRawItemRe.MatchString(path)
	case "kind", "fingerprint":
		return has["kind"] == "compute#metadata"
	case "sshauthorizedkeys":
		return true
	}
	return false
}

// cloudRawCount: the values under n.
func cloudRawCount(n *cloudRawNode) int {
	if n.leaf {
		if n.val == "" {
			return 0
		}
		return 1
	}
	c := 0
	for _, k := range n.kids {
		c += cloudRawCount(k)
	}
	return c
}

func cloudRawPlain(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r >= 'A' && r <= 'Z':
			return r + 'a' - 'A'
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			return r
		}
		return -1
	}, s)
}

// cloudRawCut: text on one line, of cloudRawText characters at the most.
func cloudRawCut(s string) string {
	s = strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "")))
	if len(s) > cloudRawText && utf8.RuneCountInString(s) > cloudRawText {
		s = string([]rune(s)[:cloudRawText-1]) + "…"
	}
	return s
}

// cloudRawCost: the bytes s takes in the answer, written as JSON.
func cloudRawCost(s string) int {
	n := len(s)
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '"', '\\':
			n++
		case '<', '>', '&':
			n += 5
		case 0xe2:
			// the two line separators JSON writes as \u2028 and \u2029
			if i+2 < len(s) && s[i+1] == 0x80 && s[i+2]&^1 == 0xa8 {
				n += 3
			}
		}
	}
	return n
}

// cloudRawOf: a reading, and in place of what it says of the account, what
// the provider answered it with. why: what the card would have been told
// went wrong.
func cloudRawOf(ctx context.Context, prov *cloudProvider, k cloudKey, q cloudQuery, now time.Time) any {
	w := &cloudRaw{}
	pub := map[string]bool{}
	for _, n := range prov.Public {
		pub[n] = true
	}
	for n, v := range k.F {
		if v = strings.TrimSpace(v); !pub[n] && len(v) >= 12 {
			w.hide = append(w.hide, v)
		}
	}
	q.Raw = false
	res := prov.Read(context.WithValue(ctx, cloudRawKey{}, w), k, q)
	why := ""
	m, _ := res.(map[string]any)
	if m["ok"] == false {
		why, _ = m["error"].(string)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	// gone: what answered goes by the name of the thing asked for, and is
	// another (Google Cloud's instances)
	if (len(w.asks) == 0 && why != "") || why == "gone" {
		return res
	}
	// the short answers whole, the long ones an even part of what is left
	order := append([]*cloudRawAsk{}, w.asks...)
	sort.SliceStable(order, func(a, b int) bool { return order[a].size < order[b].size })
	room := cloudRawAll
	for i, a := range order {
		part := room / (len(order) - i)
		used, n := cloudRawCost(a.name)+cloudRawCost(a.of)+len(a.host)+60, 0
		for _, r := range a.rows {
			c := cloudRawCost(r.path) + cloudRawCost(r.val) + 12
			if used+c > part {
				break
			}
			used += c
			n++
		}
		a.left += len(a.rows) - n
		a.rows = a.rows[:n]
		room -= used
	}
	asks := make([]any, len(w.asks))
	for i, a := range w.asks {
		rows := make([]any, len(a.rows))
		for j, r := range a.rows {
			if r.hid {
				rows[j] = []any{r.path}
			} else {
				rows[j] = []any{r.path, r.val}
			}
		}
		o := map[string]any{"n": cloudRawCut(a.name), "h": a.host, "of": a.of, "s": a.status, "f": rows, "left": a.left}
		if a.cut {
			o["cut"] = true
		}
		asks[i] = o
	}
	out := map[string]any{"ok": true, "raw": true, "captured_at": now.Unix(), "asks": asks, "left": w.left}
	if why != "" {
		out["why"] = why
	}
	// where a list goes on from (cloud_awslist.go), for the next to be asked
	if m["rest"] != nil {
		out["rest"] = m["rest"]
	}
	return out
}
