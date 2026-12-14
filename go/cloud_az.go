package main

/* ── Microsoft Azure, read and changed with a service principal ──

   A port of the site's functions/_lib/azure.js (2026-11-30 to 2026-12-14),
   answering in its shapes: an app registration's client ID and client
   secret, the directory (tenant) it belongs to and the subscription it may
   read. Two cards use it: Azure (the subscription's virtual machines, what
   each sent out this month and what the month has cost) and Firewalls (each
   virtual machine's network security groups and their inbound rules, a rule
   added or taken away).

   The secret buys an access token with the OAuth 2.0 client credentials
   grant at login.microsoftonline.com, and Azure Resource Manager is called
   with that token at management.azure.com alone; neither follows a redirect.
   Azure's own error text is not passed on, only which kind of refusal it
   was.

   What is read:
     machines   Virtual Machines - List All (statusOnly=true), Network
                Interfaces - List All and Public IP Addresses - List All.
     traffic    Metrics - List, "Network Out Total", its total a day, for
                the UTC month so far, ten machines at most.
     bill       Cost Management's Query - Usage: ActualCost, MonthToDate,
                grouped by ServiceName.
     label      Subscriptions - Get, its display name.
     firewall   the security groups on each machine's interfaces and on
                their subnets (Virtual Networks - List All, Network Security
                Groups - List All, and Get for one the list did not carry).
     detail     one machine by its ref (its resource group and name, each
                written as a URL component, then its vmId): Virtual Machines
                - Get with its instance view, its network interface, its
                backup status, its locks and its last 24 hours.
   What is changed: rules added to one network security group and others
   taken from it, in one write (Create Or Update, under If-Match with the
   etag the group was read with); a machine started, deallocated,
   restarted or powered off.

   An operation makes 44 calls at most, the token's included: each call is
   tried a second time, after a throttled answer, only while that leaves the
   whole at 44 (azCap). */

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"math"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	azARM        = "https://management.azure.com"
	azVCompute   = "2026-04-01"
	azVNetwork   = "2026-03-01"
	azVMetrics   = "2023-10-01"
	azVCost      = "2026-06-01"
	azVSubs      = "2022-12-01"
	azVBackup    = "2026-11-01"
	azVLocks     = "2016-09-01"
	azMax        = 40
	azTrafficMax = 10
	azNSGReads   = 10
	azCap        = 44
	azRefMax     = 1024
)

// the first tries of each operation, the token's included: what the second
// tries are left (azCap less these)
var azFirst = map[string]int{"summary": 1 + 9 + 1 + 3 + azTrafficMax, "firewall": 1 + 9 + 3 + 3 + azNSGReads, "change": 3 + 6, "detail": 6, "power": 3}

// the resource IDs a path is built from: a resource group (letters and
// digits of any script, with the marks and joining characters that may go
// with them, _ ( ) - and . not last, up to 90), then a virtual machine's or
// a network interface's own name (anything but a control character,
// / \ ? # %, or a "." or ".." alone, up to 80), or a security group's
const (
	azRG    = `[-\w().\p{L}\p{M}\p{N}\p{Pc}]{0,89}[-\w()\p{L}\p{M}\p{N}\p{Pc}]`
	azName  = `[^\x00-\x1f\x7f/\\?#%]{1,80}`
	azSubID = `/subscriptions/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/resourceGroups/(` + azRG + `)/providers/`
)

var (
	azGUIDRe    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	azSecretRe  = regexp.MustCompile(`^[\x21-\x7e]{16,200}$`)
	azVMIDRe    = regexp.MustCompile(`(?i)^` + azSubID + `Microsoft\.Compute/virtualMachines/(` + azName + `)$`)
	azNICIDRe   = regexp.MustCompile(`(?i)^` + azSubID + `Microsoft\.Network/networkInterfaces/(` + azName + `)$`)
	azNSGIDRe   = regexp.MustCompile(`(?i)^` + azSubID + `Microsoft\.Network/networkSecurityGroups/(\w[-\w.]{0,79})$`)
	azRefRe     = regexp.MustCompile(`^id:(\w[-\w.]{0,79})~([0-9a-f]{18})$`)
	azRGOneRe   = regexp.MustCompile(`^` + azRG + `$`)
	azNameOneRe = regexp.MustCompile(`^` + azName + `$`)
	azTokenRe   = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]+$`)
	azBearerRe  = regexp.MustCompile(`(?i)^bearer$`)
	azRateRe    = regexp.MustCompile(`^(?:TooManyRequests|SubscriptionRequestsThrottled|ResourceRequestsThrottled|RetryableErrorDueToAnotherOperation|AnotherOperationInProgress)$`)
	azKeyRe     = regexp.MustCompile(`^(?:InvalidAuthenticationToken|InvalidAuthenticationTokenTenant|SubscriptionNotFound)$`)
	// a resource provider the subscription is not registered with; a
	// subscription disabled, or of a kind Cost Management shows no costs for
	azOpenRe     = regexp.MustCompile(`^(?:MissingSubscriptionRegistration|SubscriptionNotRegistered|ReadOnlyDisabledSubscription|AccountCostDisabled|DepartmentCostDisabled|IndirectCostDisabled|DisallowedOperation|SubscriptionTypeNotSupported)$`)
	azDenyRe     = regexp.MustCompile(`^(?:AuthorizationFailed|LinkedAuthorizationFailed|RBACAccessDenied|BillingAccessDenied|RequestDisallowedByPolicy)$`)
	azPowerRe    = regexp.MustCompile(`(?i)^PowerState/(\w{1,20})$`)
	azConflictRe = regexp.MustCompile(`^(?:OperationNotAllowed|Conflict|ScopeLocked|ResourceUpdateBlockedOnPlatformUpdate)$`)
	azVersionRe  = regexp.MustCompile(`^\d[\w.-]*$`)
	azImageRe    = regexp.MustCompile(`(?i)/images/([^/]{1,80})(?:/versions/[^/]{1,40})?$`)
	azSubnetRe   = regexp.MustCompile(`(?i)/virtualNetworks/([^/]{1,80})/subnets/([^/]{1,80})$`)
	azRegionRe   = regexp.MustCompile(`^[a-z0-9]{2,40}$`)
	azCurRe      = regexp.MustCompile(`^[A-Z]{3}$`)
	azSpanRe     = regexp.MustCompile(`^(\d{1,5})(?:-(\d{1,5}))?$`)
	azWordRe     = regexp.MustCompile(`^[A-Za-z][\w.-]*$`)
	azNotWordRe  = regexp.MustCompile(`[^a-z0-9]`)
	azEtagRe     = regexp.MustCompile(`^(?:W/)?"[\x21\x23-\x7e]{1,200}"$`)
	azWSRe       = regexp.MustCompile(`[` + jsWS + `]+`)
	// what may be asked of a machine in each power state
	azCan = map[string][]string{"running": {"stop", "reboot", "poweroff"}, "stopped": {"start", "stop"}, "deallocated": {"start"}}
	// each the card asks for, as Virtual Machines names it (Azure has no hard
	// reset)
	azVerb = map[string]string{"start": "start", "stop": "deallocate", "reboot": "restart", "poweroff": "powerOff"}
	// Esp and Ah by their protocol numbers, as the card names them
	azShow = map[string]string{"tcp": "tcp", "udp": "udp", "icmp": "icmp", "*": "all", "esp": "p50", "ah": "p51"}
	azEdit = map[string]bool{"tcp": true, "udp": true, "icmp": true, "all": true}
	// what a rule lets in, as Azure keeps it: a rule edited in place keeps its
	// name, so a removal names this too
	azAccess = []string{"protocol", "sourceAddressPrefix", "sourceAddressPrefixes", "sourceApplicationSecurityGroups", "sourcePortRange", "sourcePortRanges", "destinationAddressPrefix", "destinationAddressPrefixes", "destinationApplicationSecurityGroups", "destinationPortRange", "destinationPortRanges", "access", "priority", "direction"}
	// how a write is waited for: the group read again this many times at
	// most, so many milliseconds apart (at a wait of 900)
	azSettle = []int{1000, 1500, 2000, 3000, 4000, 5000}
	// the metrics detail reads: its key in series, Azure's name and unit
	azRead = []struct{ key, name, unit string }{
		{"cpu", "Percentage CPU", "Percent"}, {"mem", "Available Memory Percentage", "Percent"},
		{"net_in", "Network In Total", "Bytes"}, {"net_out", "Network Out Total", "Bytes"},
		{"disk_r", "Disk Read Bytes", "Bytes"}, {"disk_w", "Disk Write Bytes", "Bytes"},
	}
	// azTokenURL: where a token is bought, for a tenant; the tests change it
	azTokenURL = func(tenant string) string {
		return "https://login.microsoftonline.com/" + tenant + "/oauth2/v2.0/token"
	}
)

func init() {
	cloudProviders["az"] = &cloudProvider{
		Name:   "Azure",
		Max:    4,
		Check:  azCheck,
		Public: []string{"tenant", "client", "sub"},
		Read: func(ctx context.Context, k cloudKey, q cloudQuery) any {
			if q.Svc != "" || q.Region != "" {
				return cloudFail("bad-request")
			}
			c := azCredsOf(k.F)
			if c == nil {
				return cloudFail("bad-key")
			}
			switch q.Op {
			case "summary":
				return cloudTold(azSummary(ctx, c))
			case "firewall":
				return cloudTold(azFirewall(ctx, c))
			case "detail":
				if !cloudRefOK(q.Ref) {
					return cloudFail("bad-request")
				}
				return cloudTold(cloudBare(azDetail(ctx, c, q.Ref)))
			}
			return cloudFail("bad-request")
		},
		Change: func(ctx context.Context, k cloudKey, ch cloudChange) map[string]any {
			if ch.Svc != "" || ch.Region != "" {
				return cloudFail("bad-request")
			}
			c := azCredsOf(k.F)
			if c == nil {
				return cloudFail("bad-key")
			}
			return cloudTold(azChange(ctx, c, ch.Set, ch.Kind, ch.Add, ch.Remove))
		},
		Power: func(ctx context.Context, k cloudKey, q cloudQuery) map[string]any {
			if q.Svc != "" || q.Region != "" || !cloudPowerAction[q.Action] || !cloudRefOK(q.Ref) {
				return cloudFail("bad-request")
			}
			c := azCredsOf(k.F)
			if c == nil {
				return cloudFail("bad-key")
			}
			return cloudTold(azPower(ctx, c, q.Ref, q.Action))
		},
	}
}

// ── the key ──

type azCreds struct{ tenant, client, secret, sub string }

func azCredsOf(f map[string]string) *azCreds {
	c := &azCreds{tenant: strings.ToLower(jsTrim(f["tenant"])), client: strings.ToLower(jsTrim(f["client"])), secret: jsTrim(f["secret"]), sub: strings.ToLower(jsTrim(f["sub"]))}
	if !azGUIDRe.MatchString(c.tenant) || !azGUIDRe.MatchString(c.client) || !azSecretRe.MatchString(c.secret) || !azGUIDRe.MatchString(c.sub) {
		return nil
	}
	return c
}

// azCheck: the tenant, the client and the subscription (GUIDs, lower case)
// and the client's secret; the client and subscription name the key.
func azCheck(f map[string]string) (map[string]string, string, string) {
	c := azCredsOf(f)
	if c == nil {
		return nil, "", "bad-token-shape"
	}
	return map[string]string{"tenant": c.tenant, "client": c.client, "secret": c.secret, "sub": c.sub}, c.client + "@" + c.sub, ""
}

// ── refs ──

// azRefOf: a machine's ref, its resource group and name each written as a
// URL component, then its vmId; "" for a machine without a vmId, or whose
// ref would be longer than azRefMax.
func azRefOf(rg, name, vmID string) string {
	a, ok1 := jsEnc(rg)
	b, ok2 := jsEnc(name)
	if !ok1 || !ok2 {
		return ""
	}
	ref := a + "/" + b + "/" + vmID
	if !azGUIDRe.MatchString(vmID) || jsLen(ref) > azRefMax {
		return ""
	}
	return ref
}

type azVM struct{ ref, name, vmID, id, path string }

// azByRef: the machine a ref names; nil when it is not one the summary
// would have given, each part written exactly as it writes it.
func azByRef(c *azCreds, ref string) *azVM {
	if jsLen(ref) > azRefMax {
		return nil
	}
	p := strings.Split(ref, "/")
	if len(p) != 3 || !azGUIDRe.MatchString(p[2]) {
		return nil
	}
	rg, err1 := url.PathUnescape(p[0])
	name, err2 := url.PathUnescape(p[1])
	if err1 != nil || err2 != nil || !utf8.ValidString(rg) || !utf8.ValidString(name) {
		return nil
	}
	if !azRGOneRe.MatchString(rg) || !azNameOK(name) || jsEncOf(rg) != p[0] || jsEncOf(name) != p[1] {
		return nil
	}
	return &azVM{ref: ref, name: name, vmID: strings.ToLower(p[2]),
		id:   "/subscriptions/" + c.sub + "/resourceGroups/" + rg + "/providers/Microsoft.Compute/virtualMachines/" + name,
		path: "/subscriptions/" + c.sub + "/resourceGroups/" + jsEncOf(rg) + "/providers/Microsoft.Compute/virtualMachines/" + jsEncOf(name)}
}

// azNameOK: a machine's or an interface's own name, never "." or "..".
func azNameOK(s string) bool { return s != "." && s != ".." && azNameOneRe.MatchString(s) }

// azID: a resource ID as re takes it, its name not "." or ".."; nil where it
// is not one.
func azID(re *regexp.Regexp, v any) []string {
	s, ok := v.(string)
	if !ok {
		return nil
	}
	m := re.FindStringSubmatch(s)
	if m == nil || m[3] == "." || m[3] == ".." {
		return nil
	}
	return m
}

// ── calls ──

// azS: one operation's session: its token, and the second tries it has
// left.
type azS struct {
	ctx   context.Context
	c     *azCreds
	token string
	mu    sync.Mutex
	spare int
}

// azR: an answer: its body (nil when it is no JSON), its text, Azure's
// status and code; fail where it is a refusal.
type azR struct {
	j      any
	raw    []byte
	status int
	code   string
	fail   map[string]any
}

// data: the body as an object; {} for anything else.
func (r azR) data() map[string]any {
	if m := jObj(r.j); m != nil {
		return m
	}
	return map[string]any{}
}

// jsForm: a value as URLSearchParams writes it.
func jsForm(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '*' || c == '-' || c == '.' || c == '_':
			b.WriteByte(c)
		case c == ' ':
			b.WriteByte('+')
		default:
			b.WriteString("%" + strings.ToUpper(hex.EncodeToString([]byte{c})))
		}
	}
	return b.String()
}

// azToken: an access token for Azure Resource Manager. A wrong secret, an
// expired one, an application or a directory not found, a disabled
// application: the key is refused. Conditional Access blocking the
// application (53003): it may not.
func azToken(ctx context.Context, c *azCreds) (string, map[string]any) {
	body := "client_id=" + jsForm(c.client) + "&scope=" + jsForm("https://management.azure.com/.default") + "&client_secret=" + jsForm(c.secret) + "&grant_type=client_credentials"
	r := restDo(ctx, "POST", azTokenURL(c.tenant), map[string]string{"content-type": "application/x-www-form-urlencoded", "accept": "application/json"}, nil, body, false)
	if r.status == 0 {
		return "", cloudFail("unreachable")
	}
	j := jObj(r.j)
	if t, ok := j["access_token"].(string); r.status == 200 && ok && len(t) >= 20 && len(t) <= 12000 && azTokenRe.MatchString(t) {
		if tt := j["token_type"]; tt == nil || azBearerRe.MatchString(jsStringOf(tt)) {
			return t, nil
		}
	}
	err, _ := j["error"].(string)
	has := func(code float64) bool {
		for _, v := range jArr(j["error_codes"]) {
			if f, ok := jNum(v); ok && f == code {
				return true
			}
		}
		return false
	}
	switch {
	case r.status == 429 || has(50196):
		return "", cloudFail("rate-limited")
	case has(53003):
		return "", cloudFail("no-access")
	case (r.status == 400 || r.status == 401) && err != "invalid_scope" && err != "temporarily_unavailable":
		return "", cloudFail("bad-key")
	}
	return "", cloudFail("refused")
}

// azSession: the token, bought once more a little later where it was
// throttled; first: the operation's first tries.
func azSession(ctx context.Context, c *azCreds, first string) (*azS, map[string]any) {
	s := &azS{ctx: ctx, c: c, spare: azCap - azFirst[first]}
	t, f := azToken(ctx, c)
	if f != nil && f["error"] == "rate-limited" && s.take() {
		cloudPause(ctx, restWait)
		t, f = azToken(ctx, c)
	}
	if f != nil {
		return nil, f
	}
	s.token = t
	return s, nil
}

// take: a second try, while the operation has one left.
func (s *azS) take() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.spare < 1 {
		return false
	}
	s.spare--
	return true
}

// call: one call to Azure Resource Manager. side: a reading the rest does
// without (the bill, the traffic, the label): the token the machines were
// read with refused there is a permission missing. ifMatch: a write's etag,
// whose failed precondition (412) is a change made elsewhere.
func (s *azS) call(method, u string, body any, side bool, ifMatch string) azR {
	if strings.Contains(u, "/providers/Microsoft.Insights/metrics?") && !cloudFreeTake("az", 1) {
		return azR{fail: cloudFreeOut()}
	}
	head := map[string]string{"authorization": "Bearer " + s.token, "accept": "application/json"}
	if ifMatch != "" {
		head["if-match"] = ifMatch
	}
	r := restDo(s.ctx, method, u, head, body, "", false)
	if r.status == 0 {
		return azR{fail: cloudFail("unreachable")}
	}
	if r.status >= 200 && r.status < 300 {
		return azR{j: r.j, raw: r.raw, status: r.status}
	}
	// ARM wraps its code in error; Azure Monitor's ErrorResponse carries it
	// on its own
	var e any
	if jsObjLike(r.j) {
		e = r.j
		if jsObjLike(jObj(r.j)["error"]) {
			e = jObj(r.j)["error"]
		}
	}
	code, _ := jObj(e)["code"].(string)
	st := r.status
	why := "refused"
	switch {
	case st == 412 && ifMatch != "":
		why = "changed"
	case st == 429 || azRateRe.MatchString(code):
		why = "rate-limited"
	case azOpenRe.MatchString(code):
		why = "not-open"
	case side && (st == 401 || st == 403 || azKeyRe.MatchString(code) || azDenyRe.MatchString(code)):
		why = "no-access"
	case azKeyRe.MatchString(code):
		why = "bad-key"
	case azDenyRe.MatchString(code) || st == 403:
		why = "no-access"
	case st == 401:
		why = "bad-key"
	}
	return azR{j: r.j, status: st, code: code, fail: cloudFail(why)}
}

// calm: a call throttled is tried once more, a little later, while the
// operation has a second try left.
func (s *azS) calm(method, u string, body any, side bool, ifMatch string) azR {
	r := s.call(method, u, body, side, ifMatch)
	if r.fail == nil || r.fail["error"] != "rate-limited" || !s.take() {
		return r
	}
	cloudPause(s.ctx, restWait)
	return s.call(method, u, body, side, ifMatch)
}

// azRoad: a next page Azure names, followed only on management.azure.com
// and under the path first asked.
func azRoad(link, path string) string {
	if link == "" || jsLen(link) > 4096 {
		return ""
	}
	u, err := url.Parse(link)
	if err != nil || u.Opaque != "" {
		return ""
	}
	u = u.ResolveReference(&url.URL{})
	if strings.ToLower(u.Scheme) != "https" || strings.ToLower(u.Hostname()) != "management.azure.com" || (u.Port() != "" && u.Port() != "443") {
		return ""
	}
	if u.User != nil && (u.User.Username() != "" || func() bool { _, has := u.User.Password(); return has }()) {
		return ""
	}
	p, want := strings.ToLower(u.EscapedPath()), strings.ToLower(path)
	// a dot written as %2e is a step up all the same
	for _, seg := range strings.Split(p, "/") {
		if d := strings.ReplaceAll(seg, "%2e", "."); d == "." || d == ".." {
			return ""
		}
	}
	if p != want && !strings.HasPrefix(p, want+"/") {
		return ""
	}
	out := "https://management.azure.com" + u.EscapedPath()
	if u.RawQuery != "" || u.ForceQuery {
		out += "?" + u.RawQuery
	}
	return out
}

// pages: the items of a list, three pages at most; more: a page was left
// unread.
func (s *azS) pages(path, query string) ([]map[string]any, bool, map[string]any) {
	list := []map[string]any{}
	u, more := azARM+path+"?"+query, false
	for i := 0; i < 3 && u != ""; i++ {
		r := s.calm("GET", u, nil, false, "")
		if r.fail != nil {
			return nil, false, r.fail
		}
		d := r.data()
		for _, v := range jArr(d["value"]) {
			if o := jObj(v); o != nil {
				list = append(list, o)
			}
		}
		next, _ := d["nextLink"].(string)
		u = azRoad(next, path)
		if next != "" && (u == "" || i == 2) {
			more = true
		}
	}
	return list, more, nil
}

func azLow(v any) string {
	s, _ := v.(string)
	return strings.ToLower(s)
}

// azQ: a query string, its names in the order given.
func azQ(o [][2]string) string {
	l := make([]string, len(o))
	for i, p := range o {
		l[i] = jsEncOf(p[0]) + "=" + jsEncOf(p[1])
	}
	return strings.Join(l, "&")
}

// ── the machines ──

// azPower: "PowerState/running" and its like, as Azure words them; when
// none came, what is being done to the machine, if anything.
func azPowerOf(pr map[string]any) string {
	for _, x := range jArr(jObj(pr["instanceView"])["statuses"]) {
		if code, ok := jObj(x)["code"].(string); ok {
			if m := azPowerRe.FindStringSubmatch(code); m != nil {
				return strings.ToLower(m[1])
			}
		}
	}
	if p := azLow(pr["provisioningState"]); p != "" && p != "succeeded" {
		return cloudCut(p, 20)
	}
	return "unknown"
}

type azIns struct {
	id, name, state, zone, typ, host, ref, path string
	created                                     int64
	ip4, ip6, priv, nsgs, subnets               []string
}

// azPrimary: 0 for a reference whose properties say it is the primary one.
func azPrimary(v any) int {
	if jObj(jObj(v)["properties"])["primary"] == true {
		return 0
	}
	return 1
}

// azMachines: the subscription's virtual machines with the addresses of
// their network interfaces, the security groups on those interfaces and the
// subnets they are in. IDs are compared without case.
func azMachines(s *azS) ([]*azIns, int, bool, map[string]any) {
	sub := "/subscriptions/" + s.c.sub + "/providers/"
	type got struct {
		list []map[string]any
		more bool
		fail map[string]any
	}
	var vms, nics, pips got
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		vms.list, vms.more, vms.fail = s.pages(sub+"Microsoft.Compute/virtualMachines", "api-version="+azVCompute+"&statusOnly=true")
	}()
	go func() {
		defer wg.Done()
		nics.list, nics.more, nics.fail = s.pages(sub+"Microsoft.Network/networkInterfaces", "api-version="+azVNetwork)
	}()
	go func() {
		defer wg.Done()
		pips.list, pips.more, pips.fail = s.pages(sub+"Microsoft.Network/publicIPAddresses", "api-version="+azVNetwork)
	}()
	wg.Wait()
	for _, g := range []got{vms, nics, pips} {
		if g.fail != nil {
			return nil, 0, false, g.fail
		}
	}
	type pub struct {
		ip string
		v6 bool
	}
	pip := map[string]pub{}
	for _, p := range pips.list {
		pr := jObj(p["properties"])
		a, _ := pr["ipAddress"].(string)
		if id, ok := p["id"].(string); ok && a != "" {
			pip[strings.ToLower(id)] = pub{cloudCut(a, 60), pr["publicIPAddressVersion"] == "IPv6" || strings.Contains(a, ":")}
		}
	}
	type nic struct {
		ip4, ip6, priv, subnets []string
		nsg                     string
	}
	nicOf, byVM := map[string]*nic{}, map[string][]string{}
	for _, n := range nics.list {
		id, ok := n["id"].(string)
		if !ok {
			continue
		}
		pr := jObj(n["properties"])
		x := &nic{ip4: []string{}, ip6: []string{}, priv: []string{}, subnets: []string{}}
		x.nsg, _ = jObj(pr["networkSecurityGroup"])["id"].(string)
		for _, icv := range jArr(pr["ipConfigurations"]) {
			p := jObj(jObj(icv)["properties"])
			if a, ok := p["privateIPAddress"].(string); ok && a != "" {
				x.priv = append(x.priv, cloudCut(a, 60))
			}
			if pid, ok := jObj(p["publicIPAddress"])["id"].(string); ok {
				if b, has := pip[strings.ToLower(pid)]; has {
					if b.v6 {
						x.ip6 = append(x.ip6, b.ip)
					} else {
						x.ip4 = append(x.ip4, b.ip)
					}
				}
			}
			if sid, ok := jObj(p["subnet"])["id"].(string); ok {
				x.subnets = append(x.subnets, strings.ToLower(sid))
			}
		}
		nicOf[strings.ToLower(id)] = x
		if vm, ok := jObj(pr["virtualMachine"])["id"].(string); ok && vm != "" {
			byVM[strings.ToLower(vm)] = append(byVM[strings.ToLower(vm)], strings.ToLower(id))
		}
	}
	list := []*azIns{}
	for _, v := range vms.list {
		m := azID(azVMIDRe, v["id"])
		if m == nil || strings.ToLower(m[1]) != s.c.sub {
			continue
		}
		pr := jObj(v["properties"])
		// vmId stays with a machine for its life; its resource group and name
		// otherwise
		vmID := ""
		if id, ok := pr["vmId"].(string); ok && azGUIDRe.MatchString(id) {
			vmID = strings.ToLower(id)
		}
		refs := []any{}
		for _, r := range jArr(jObj(pr["networkProfile"])["networkInterfaces"]) {
			if _, ok := jObj(r)["id"].(string); ok {
				refs = append(refs, r)
			}
		}
		sort.SliceStable(refs, func(a, b int) bool { return azPrimary(refs[a]) < azPrimary(refs[b]) })
		ids := []string{}
		for _, r := range refs {
			cloudKeep(&ids, strings.ToLower(jObj(r)["id"].(string)))
		}
		for _, id := range byVM[strings.ToLower(v["id"].(string))] {
			cloudKeep(&ids, id)
		}
		zone := ""
		if z := jArr(v["zones"]); len(z) > 0 {
			if zs, ok := z[0].(string); ok {
				zone = cloudCut(zs, 8)
			}
		}
		i := &azIns{name: jText(v["name"], 80), state: azPowerOf(pr), zone: jText(v["location"], 40), typ: jText(jObj(pr["hardwareProfile"])["vmSize"], 40),
			created: cloudWhen(jStr(pr["timeCreated"])), ip4: []string{}, ip6: []string{}, priv: []string{}, nsgs: []string{}, subnets: []string{}, ref: azRefOf(m[2], m[3], vmID),
			path: "/subscriptions/" + s.c.sub + "/resourceGroups/" + jsEncOf(m[2]) + "/providers/Microsoft.Compute/virtualMachines/" + jsEncOf(m[3])}
		i.id = vmID
		if i.id == "" {
			i.id = cloudCut(strings.ToLower(m[2]+"/"+m[3]), 180)
		}
		if i.name == "" {
			i.name = cloudCut(m[3], 80)
		}
		if zone != "" {
			i.zone += "-" + zone
		}
		host := jObj(pr["osProfile"])["computerName"]
		if !jsTrue(host) {
			host = jObj(pr["instanceView"])["computerName"]
		}
		i.host = jText(host, 80)
		for _, id := range ids {
			x := nicOf[id]
			if x == nil {
				continue
			}
			for _, a := range x.ip4 {
				cloudKeep(&i.ip4, a)
			}
			for _, a := range x.ip6 {
				cloudKeep(&i.ip6, a)
			}
			for _, a := range x.priv {
				cloudKeep(&i.priv, a)
			}
			for _, a := range x.subnets {
				cloudKeep(&i.subnets, a)
			}
			cloudKeep(&i.nsgs, x.nsg)
		}
		list = append(list, i)
	}
	return list, len(list), vms.more || nics.more || pips.more || len(list) > azMax, nil
}

// azTraffic: what each machine sent out this month, a day at a time
// (bytes): "Network Out Total", its total a day from the first of the month
// (UTC) to now. A day with no reading is null. Running machines and those
// with a public address first, ten at most.
func azTraffic(s *azS, list []*azIns, now time.Time) (map[string][]any, map[string]any) {
	startMS, days := cloudMonth(now)
	start := float64(startMS)
	end := cloudFloorDiv(now.UnixMilli(), 60000) * 60000
	if end < startMS+60000 {
		end = startMS + 60000
	}
	rank := func(i *azIns) int {
		r := 2
		if i.state == "running" {
			r = 0
		}
		if len(i.ip4) == 0 && len(i.ip6) == 0 {
			r++
		}
		return r
	}
	order := append([]*azIns{}, list...)
	sort.SliceStable(order, func(a, b int) bool { return rank(order[a]) < rank(order[b]) })
	if len(order) > azTrafficMax {
		order = order[:azTrafficMax]
	}
	out := map[string][]any{}
	var fail map[string]any
	var mu sync.Mutex
	cloudEach(len(order), len(order), func(n int) {
		i := order[n]
		r := s.calm("GET", azARM+i.path+"/providers/Microsoft.Insights/metrics?"+azQ([][2]string{
			{"api-version", azVMetrics}, {"metricnames", "Network Out Total"}, {"aggregation", "Total"}, {"interval", "P1D"},
			{"timespan", cloudISOs(startMS/1000) + "/" + cloudISOs(end/1000)}, {"metricnamespace", "Microsoft.Compute/virtualMachines"},
		}), nil, true, "")
		mu.Lock()
		defer mu.Unlock()
		if r.fail != nil {
			if fail == nil {
				fail = r.fail
			}
			return
		}
		var m map[string]any
		for _, x := range jArr(r.data()["value"]) {
			if azLow(jObj(jObj(x)["name"])["value"]) == "network out total" {
				m = jObj(x)
				break
			}
		}
		// a metric Azure Monitor could not query is said so in it, with an
		// errorCode other than Success
		if ec, ok := m["errorCode"].(string); ok && ec != "Success" {
			if fail == nil {
				fail = cloudFail("refused")
			}
			return
		}
		day := make([]any, days)
		for _, ser := range jArr(m["timeseries"]) {
			for _, pv := range jArr(jObj(ser)["data"]) {
				p := jObj(pv)
				t, tok := cloudParseMS(p["timeStamp"])
				at := math.Floor((t - start) / cloudDayMS)
				total, nok := jNum(p["total"])
				if !tok || !(at >= 0 && at < float64(days)) || !nok {
					continue
				}
				prev, _ := day[int(at)].(float64)
				day[int(at)] = prev + total
			}
		}
		for k, v := range day {
			if f, ok := v.(float64); ok {
				day[k] = jsRound(f)
			}
		}
		out[i.id] = day
	})
	if len(out) > 0 || fail == nil {
		return out, nil
	}
	return nil, fail
}

// azBill: what the month has cost so far, by service: Query - Usage, its
// own columns found by name, every page it names (three at most).
func azBill(s *azS) (map[string]any, map[string]any) {
	path := "/subscriptions/" + s.c.sub + "/providers/Microsoft.CostManagement/query"
	body := map[string]any{"type": "ActualCost", "timeframe": "MonthToDate", "dataset": map[string]any{"granularity": "None",
		"aggregation": map[string]any{"totalCost": map[string]any{"name": "PreTaxCost", "function": "Sum"}},
		"grouping":    []any{map[string]any{"type": "Dimension", "name": "ServiceName"}}}}
	keys, by := []string{}, map[string]float64{}
	u, sum, cur := azARM+path+"?api-version="+azVCost, 0.0, ""
	for i := 0; i < 3 && u != ""; i++ {
		r := s.calm("POST", u, body, true, "")
		if r.fail != nil {
			return nil, r.fail
		}
		prv := r.data()["properties"]
		if !jsObjLike(prv) {
			break
		}
		pr := jObj(prv)
		cols := []string{}
		for _, x := range jArr(pr["columns"]) {
			cols = append(cols, azLow(jObj(x)["name"]))
		}
		idx := func(n string) int {
			for k, c := range cols {
				if c == n {
					return k
				}
			}
			return -1
		}
		ci := -1
		for _, n := range []string{"totalcost", "pretaxcost", "cost"} {
			if k := idx(n); k >= 0 {
				ci = k
				break
			}
		}
		si, ui := idx("servicename"), idx("currency")
		if ci < 0 {
			return nil, cloudFail("refused")
		}
		at := func(row []any, k int) any {
			if k >= 0 && k < len(row) {
				return row[k]
			}
			return nil
		}
		for _, rv := range jArr(pr["rows"]) {
			row, ok := rv.([]any)
			if !ok {
				continue
			}
			v := jFin(at(row, ci))
			sum += v
			if cur == "" && ui >= 0 {
				cur = jText(at(row, ui), 8)
			}
			k := ""
			if si >= 0 {
				k = jText(at(row, si), 60)
			}
			if k == "" {
				k = "—"
			}
			if _, has := by[k]; !has {
				keys = append(keys, k)
			}
			by[k] += v
		}
		next, _ := pr["nextLink"].(string)
		u = azRoad(next, path)
	}
	pos := []string{}
	for _, k := range jsOrder(keys) {
		if by[k] > 0 {
			pos = append(pos, k)
		}
	}
	sort.SliceStable(pos, func(a, b int) bool { return by[pos[a]] > by[pos[b]] })
	if len(pos) > 6 {
		pos = pos[:6]
	}
	top := []any{}
	for _, k := range pos {
		top = append(top, map[string]any{"name": k, "amount": cloudR2(by[k])})
	}
	if !azCurRe.MatchString(cur) {
		cur = ""
	}
	return map[string]any{"amount": cloudR2(sum), "currency": cur, "top": top}, nil
}

// jsOrder: names in the order Object.keys gives them, those that are array
// indexes first, by their numbers.
func jsOrder(keys []string) []string {
	var b strings.Builder
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteByte(',')
		}
		jsString(&b, k)
		b.WriteString(":0")
	}
	b.WriteByte('}')
	return jsKeysOf([]byte(b.String()))
}

// azSubName: the subscription's display name, for a label; "" when it may
// not be read, and never an address.
func azSubName(s *azS) string {
	r := s.calm("GET", azARM+"/subscriptions/"+s.c.sub+"?api-version="+azVSubs, nil, true, "")
	n := ""
	if r.fail == nil {
		n = jText(r.data()["displayName"], 80)
	}
	if strings.Contains(n, "@") {
		return ""
	}
	return n
}

func azSummary(ctx context.Context, c *azCreds) map[string]any {
	now := restNow()
	s, f := azSession(ctx, c, "summary")
	if f != nil {
		return f
	}
	var (
		ins         []*azIns
		count       int
		more        bool
		insF, billF map[string]any
		label       string
		bill        map[string]any
		wg          sync.WaitGroup
	)
	wg.Add(3)
	go func() { defer wg.Done(); ins, count, more, insF = azMachines(s) }()
	go func() { defer wg.Done(); label = azSubName(s) }()
	go func() { defer wg.Done(); bill, billF = azBill(s) }()
	wg.Wait()
	if insF != nil {
		return insF
	}
	shown := ins
	if len(shown) > azMax {
		shown = shown[:azMax]
	}
	days, trF := azTraffic(s, shown, now)
	list := []any{}
	for _, i := range shown {
		// pay as you go: a reservation is the bill's, not the machine's
		o := map[string]any{"id": i.id, "ref": i.ref, "name": i.name, "state": i.state, "zone": i.zone, "type": i.typ, "cpu": 0, "mem": 0,
			"ip4": i.ip4, "ip6": i.ip6, "priv": i.priv, "charge": "postpaid", "expires": 0, "created": i.created, "out": nil}
		if day, ok := days[i.id]; ok {
			o["daily"] = day
			o["out"] = cloudSumDays(day)
		}
		list = append(list, o)
	}
	u := now.UTC()
	out := map[string]any{"ok": true, "region": "", "captured_at": now.Unix(), "year": u.Year(), "month": int(u.Month()), "label": label, "instances": list, "count": count, "more": more}
	if trF != nil {
		out["traffic_error"] = trF["error"]
	}
	if bill != nil {
		out["bill"] = bill
	} else {
		out["bill_error"] = billF["error"]
	}
	return out
}

// ── one machine ──

// azSystem: the system the machine's agent reports (osName, with osVersion
// where that is a bare version it does not hold already), else the image it
// was made from, else Linux or Windows.
func azSystem(iv, sp map[string]any) string {
	n, v := jText(iv["osName"], 60), jText(iv["osVersion"], 40)
	if n != "" {
		if azVersionRe.MatchString(v) && !strings.Contains(n, v) {
			return n + " " + v
		}
		return n
	}
	im := jObj(sp["imageReference"])
	p, _ := im["publisher"].(string)
	o, _ := im["offer"].(string)
	k, _ := im["sku"].(string)
	if p != "" && o != "" && k != "" {
		return cloudCut(p+":"+o+":"+k, 120)
	}
	for _, id := range []any{im["id"], im["sharedGalleryImageId"], im["communityGalleryImageId"]} {
		if s, ok := id.(string); ok {
			if m := azImageRe.FindStringSubmatch(s); m != nil {
				return cloudCut(m[1], 80)
			}
		}
	}
	if t := jObj(sp["osDisk"])["osType"]; t == "Linux" || t == "Windows" {
		return t.(string)
	}
	return ""
}

// azDisks: the OS disk, then the data disks by LUN: each one's name, size
// (GB) and kind, "" and null where Azure does not say.
func azDisks(sp map[string]any) []any {
	one := func(d map[string]any, boot bool) map[string]any {
		var gb any
		if f, ok := jNum(d["diskSizeGB"]); ok && f >= 0 {
			gb = f
		}
		return map[string]any{"name": jText(d["name"], 80), "gb": gb, "kind": jText(jObj(d["managedDisk"])["storageAccountType"], 40), "boot": boot}
	}
	out := []any{}
	if jsObjLike(sp["osDisk"]) {
		out = append(out, one(jObj(sp["osDisk"]), true))
	}
	data := []any{}
	for _, d := range jArr(sp["dataDisks"]) {
		if jsObjLike(d) {
			data = append(data, d)
		}
	}
	sort.SliceStable(data, func(a, b int) bool { return jFin(jObj(data[a])["lun"]) < jFin(jObj(data[b])["lun"]) })
	if len(data) > 64 {
		data = data[:64]
	}
	for _, d := range data {
		out = append(out, one(jObj(d), false))
	}
	return out
}

// azTags: its tags as key=value (a key alone where the value is empty), the
// first 50, none that holds an address.
func azTags(t any, raw []byte) []string {
	o, ok := t.(map[string]any)
	if !ok {
		return []string{}
	}
	keys := jsKeysOf(raw, "tags")
	if len(keys) > 50 {
		keys = keys[:50]
	}
	out := []string{}
	for _, k := range keys {
		s := k
		if v, ok := o[k].(string); ok && v != "" {
			s = k + "=" + v
		}
		if x := cloudCut(s, 300); x != "" && !ociMailRe.MatchString(x) {
			out = append(out, x)
		}
	}
	return out
}

// azFirst: the primary one of a list of objects, else the first.
func azFirstOf(v any) map[string]any {
	l := []any{}
	for _, x := range jArr(v) {
		if jsObjLike(x) {
			l = append(l, x)
		}
	}
	sort.SliceStable(l, func(a, b int) bool { return azPrimary(l[a]) < azPrimary(l[b]) })
	if len(l) == 0 {
		return nil
	}
	if m := jObj(l[0]); m != nil {
		return m
	}
	return map[string]any{}
}

// azNetwork: the virtual network and subnet of its primary network
// interface's primary IP configuration: from the machine's own interface
// configurations when it carries them, else the interface read on its own.
func azNetwork(s *azS, pr map[string]any) string {
	np := jObj(pr["networkProfile"])
	subnet := func(ics any) string {
		ic := azFirstOf(ics)
		id, ok := jObj(jObj(ic["properties"])["subnet"])["id"].(string)
		if !ok {
			return ""
		}
		if m := azSubnetRe.FindStringSubmatch(id); m != nil {
			return cloudCut(m[1], 80) + "/" + cloudCut(m[2], 80)
		}
		return ""
	}
	if conf := azFirstOf(np["networkInterfaceConfigurations"]); conf != nil {
		return subnet(jObj(conf["properties"])["ipConfigurations"])
	}
	ref := azFirstOf(np["networkInterfaces"])
	m := azID(azNICIDRe, ref["id"])
	if m == nil || strings.ToLower(m[1]) != s.c.sub {
		return ""
	}
	r := s.calm("GET", azARM+"/subscriptions/"+s.c.sub+"/resourceGroups/"+jsEncOf(m[2])+"/providers/Microsoft.Network/networkInterfaces/"+jsEncOf(m[3])+"?api-version="+azVNetwork, nil, true, "")
	if r.fail != nil {
		return ""
	}
	return subnet(jObj(r.data()["properties"])["ipConfigurations"])
}

// azBackup: whether Azure Backup protects it (Backup Status - Get at its
// region): nil when it may not be asked or the answer says neither.
func azBackup(s *azS, vm *azVM, region string) any {
	if !azRegionRe.MatchString(region) {
		return nil
	}
	r := s.calm("POST", azARM+"/subscriptions/"+s.c.sub+"/providers/Microsoft.RecoveryServices/locations/"+region+"/backupStatus?api-version="+azVBackup,
		map[string]any{"resourceId": vm.id, "resourceType": "VM"}, true, "")
	if r.fail != nil {
		return nil
	}
	switch azLow(r.data()["protectionStatus"]) {
	case "protected":
		return true
	case "notprotected":
		return false
	}
	return nil
}

// azLocks: the locks on it, its resource group and its subscription:
// protect when one keeps it from being deleted, readOnly when one also
// refuses its power changes. protect is nil when the locks could not be
// read, or none was found on a first page that names a next.
func azLocks(s *azS, vm *azVM) (any, bool) {
	r := s.calm("GET", azARM+vm.path+"/providers/Microsoft.Authorization/locks?$filter="+jsEncOf("atScope()")+"&api-version="+azVLocks, nil, true, "")
	if r.fail != nil {
		return nil, false
	}
	me := strings.ToLower(vm.id)
	protect, readOnly := false, false
	d := r.data()
	for _, l := range jArr(d["value"]) {
		lo := jObj(l)
		level := azLow(jObj(lo["properties"])["level"])
		if level != "cannotdelete" && level != "readonly" {
			continue
		}
		id := azLow(lo["id"])
		scope := ""
		if at := strings.Index(id, "/providers/microsoft.authorization/locks/"); at > 0 {
			scope = id[:at]
		}
		if scope != "" && scope != me && !strings.HasPrefix(me, scope+"/") {
			continue
		}
		protect = true
		if level == "readonly" {
			readOnly = true
		}
	}
	if protect {
		return true, readOnly
	}
	if jsTrue(d["nextLink"]) {
		return nil, readOnly
	}
	return false, readOnly
}

// azHours: its last 24 hours, an hour at a time, from the start of the hour
// 23 hours before this one: one Metrics - List of all six readings at PT1H;
// a reading Azure gave in smaller steps is put together by the hour. An
// hour with no reading is null; memory with no reading at all is left out.
// A reading Azure could not query is left out and also said (fail).
func azHours(s *azS, vm *azVM, now time.Time) (map[string]any, map[string]any) {
	from := cloudFloorDiv(now.UnixMilli(), cloudHourMS)*cloudHourMS - 23*cloudHourMS
	end := cloudFloorDiv(now.UnixMilli(), 60000) * 60000
	names := make([]string, len(azRead))
	for k, x := range azRead {
		names[k] = x.name
	}
	r := s.calm("GET", azARM+vm.path+"/providers/Microsoft.Insights/metrics?"+azQ([][2]string{
		{"api-version", azVMetrics}, {"metricnames", strings.Join(names, ",")}, {"aggregation", "average,maximum,total"}, {"interval", "PT1H"},
		{"timespan", cloudISOs(from/1000) + "/" + cloudISOs(end/1000)}, {"metricnamespace", "Microsoft.Compute/virtualMachines"},
	}), nil, true, "")
	if r.fail != nil {
		return nil, r.fail
	}
	list := jArr(r.data()["value"])
	bad := false
	type got struct{ mean, max, total []any }
	read := func(name, unit string) *got {
		var m map[string]any
		for _, x := range list {
			if azLow(jObj(jObj(x)["name"])["value"]) == strings.ToLower(name) {
				m = jObj(x)
				break
			}
		}
		if m == nil {
			return nil
		}
		if ec, ok := m["errorCode"].(string); ok && ec != "Success" {
			bad = true
			return nil
		}
		if u, ok := m["unit"].(string); ok && u != unit {
			return nil
		}
		sum, n, max, total := make([]any, 24), make([]float64, 24), make([]any, 24), make([]any, 24)
		for _, ser := range jArr(m["timeseries"]) {
			for _, pv := range jArr(jObj(ser)["data"]) {
				p := jObj(pv)
				t, tok := cloudParseMS(p["timeStamp"])
				at := math.Floor((t - float64(from)) / cloudHourMS)
				if !tok || !(at >= 0 && at < 24) {
					continue
				}
				h := int(at)
				if v, ok := jNum(p["average"]); ok {
					prev, _ := sum[h].(float64)
					sum[h] = prev + v
					n[h]++
				}
				if v, ok := jNum(p["maximum"]); ok {
					if prev, has := max[h].(float64); has {
						max[h] = math.Max(prev, v)
					} else {
						max[h] = v
					}
				}
				if v, ok := jNum(p["total"]); ok {
					prev, _ := total[h].(float64)
					total[h] = prev + v
				}
			}
		}
		mean := make([]any, 24)
		for h, v := range sum {
			if f, ok := v.(float64); ok {
				mean[h] = f / n[h]
			}
		}
		return &got{mean, max, total}
	}
	pct := func(l []any, f func(float64) float64) []any {
		out := make([]any, len(l))
		for h, v := range l {
			if x, ok := v.(float64); ok {
				out[h] = cloudR1(math.Min(100, math.Max(0, f(x))))
			}
		}
		return out
	}
	same := func(v float64) float64 { return v }
	series := map[string]any{"from": from / 1000, "step": 3600}
	if cpu := read(azRead[0].name, azRead[0].unit); cpu != nil {
		series["cpu"], series["cpu_max"] = pct(cpu.mean, same), pct(cpu.max, same)
	}
	if mem := read(azRead[1].name, azRead[1].unit); mem != nil {
		for _, v := range mem.mean {
			if v != nil {
				series["mem"] = pct(mem.mean, func(v float64) float64 { return 100 - v })
				break
			}
		}
	}
	for _, x := range azRead[2:] {
		if g := read(x.name, x.unit); g != nil {
			b := make([]any, 24)
			for h, v := range g.total {
				if f, ok := v.(float64); ok {
					b[h] = math.Max(0, jsRound(f))
				}
			}
			series[x.key] = b
		}
	}
	if bad {
		return series, cloudFail("refused")
	}
	return series, nil
}

// azDetail: one machine, by its ref. The machine, its locks and its
// readings are asked at once, then, once it is the ref's, its network
// interface and backup status; each of those but the machine a detail does
// without when it may not be read.
func azDetail(ctx context.Context, c *azCreds, ref string) map[string]any {
	now := restNow()
	vm := azByRef(c, ref)
	if vm == nil {
		return cloudFail("bad-request")
	}
	s, f := azSession(ctx, c, "detail")
	if f != nil {
		return f
	}
	var (
		got              azR
		gone             bool
		net              string
		backups, protect any
		readOnly         bool
		series           map[string]any
		hrF              map[string]any
		wg               sync.WaitGroup
	)
	wg.Add(3)
	go func() {
		defer wg.Done()
		got = s.calm("GET", azARM+vm.path+"?$expand=instanceView&api-version="+azVCompute, nil, false, "")
		if got.fail != nil {
			return
		}
		pr := jObj(got.data()["properties"])
		if azLow(pr["vmId"]) != vm.vmID {
			gone = true
			return
		}
		// a region as its programmatic name ("eastus"), should it come as its
		// display name ("East US")
		region := azWSRe.ReplaceAllString(azLow(got.data()["location"]), "")
		var w sync.WaitGroup
		w.Add(2)
		go func() { defer w.Done(); net = azNetwork(s, pr) }()
		go func() { defer w.Done(); backups = azBackup(s, vm, region) }()
		w.Wait()
	}()
	go func() { defer wg.Done(); protect, readOnly = azLocks(s, vm) }()
	go func() { defer wg.Done(); series, hrF = azHours(s, vm, now) }()
	wg.Wait()
	if got.fail != nil {
		if got.status == 404 && got.fail["error"] == "refused" {
			return cloudFail("gone")
		}
		return got.fail
	}
	if gone {
		return cloudFail("gone")
	}
	v := got.data()
	pr := jObj(v["properties"])
	iv, sp := jObj(pr["instanceView"]), jObj(pr["storageProfile"])
	name := jText(v["name"], 80)
	if name == "" {
		name = cloudCut(vm.name, 80)
	}
	state := azPowerOf(pr)
	info := map[string]any{}
	if os := azSystem(iv, sp); os != "" {
		info["os"] = os
	}
	host := jObj(pr["osProfile"])["computerName"]
	if !jsTrue(host) {
		host = iv["computerName"]
	}
	if h := jText(host, 80); h != "" && strings.ToLower(h) != strings.ToLower(name) {
		info["host"] = h
	}
	if net != "" {
		info["net"] = net
	}
	info["disks"] = azDisks(sp)
	info["tags"] = azTags(v["tags"], got.raw)
	if backups != nil {
		info["backups"] = backups
	}
	if protect != nil {
		info["protect"] = protect
	}
	// a ReadOnly lock refuses every power change: nothing to offer
	actions := []string{}
	if !readOnly {
		actions = append(actions, azCan[state]...)
	}
	if series == nil {
		series = map[string]any{}
	}
	out := map[string]any{"ok": true, "captured_at": now.Unix(), "ref": ref, "name": name, "state": state, "actions": actions, "info": info, "series": series}
	if hrF != nil {
		out["series_error"] = hrF["error"]
	}
	return out
}

// azPower: start, stop (deallocate), reboot (restart) or poweroff (Power
// Off, skipShutdown=true) one machine, by its ref, as soon as Azure has
// taken it. It is read first and asked only when its vmId is the ref's.
func azPower(ctx context.Context, c *azCreds, ref, action string) map[string]any {
	vm, verb := azByRef(c, ref), azVerb[action]
	if vm == nil || verb == "" {
		return cloudFail("bad-request")
	}
	s, f := azSession(ctx, c, "power")
	if f != nil {
		return f
	}
	got := s.calm("GET", azARM+vm.path+"?api-version="+azVCompute, nil, false, "")
	if got.fail != nil {
		if got.status == 404 && got.fail["error"] == "refused" {
			return cloudFail("gone")
		}
		return cloudFail(got.fail["error"].(string))
	}
	if azLow(jObj(got.data()["properties"])["vmId"]) != vm.vmID {
		return cloudFail("gone")
	}
	u := azARM + vm.path + "/" + verb + "?api-version=" + azVCompute
	if verb == "powerOff" {
		u += "&skipShutdown=true"
	}
	r := s.calm("POST", u, nil, false, "")
	if r.fail == nil {
		return map[string]any{"ok": true, "state": ""}
	}
	switch {
	case r.status == 404 && r.fail["error"] == "refused":
		return cloudFail("gone")
	case azConflictRe.MatchString(r.code) || (r.status == 409 && r.fail["error"] == "refused"):
		return cloudFail("conflict")
	}
	return cloudFail(r.fail["error"].(string))
}

// ── rules ──

// azField: one of what a rule lets in, as its mark takes it.
func azField(v any) string {
	if v == nil {
		return ""
	}
	if l, ok := v.([]any); ok {
		if len(l) == 0 {
			return ""
		}
		o := make([]any, len(l))
		for i, x := range l {
			if jsObjLike(x) {
				o[i] = azLow(jObj(x)["id"])
			} else {
				o[i] = jsStringOf(x)
			}
		}
		return jsStringify(o)
	}
	return jsStringOf(v)
}

// azMark: what a rule lets in, from its properties.
func azMark(p map[string]any) string {
	l := make([]any, len(azAccess))
	for i, k := range azAccess {
		l[i] = azField(p[k])
	}
	return sha256Hex(jsStringify(l))[:18]
}

type azForm struct {
	srcs, ports []string
	asgs        []map[string]any
	dst         bool
	sp          string
}

// azFormOf: a rule's sources, destination port ranges, and whether it is
// held to a destination or to source ports (each may be one value or a
// list).
func azFormOf(p map[string]any) azForm {
	list := func(one, many any) []string {
		var l []any
		if m, ok := many.([]any); ok && len(m) > 0 {
			l = m
		} else if one == nil || one == "" {
			l = nil
		} else {
			l = []any{one}
		}
		out := []string{}
		for _, v := range l {
			s, ok := v.(string)
			if !ok {
				continue
			}
			for _, x := range strings.Split(s, ",") {
				if x = jsTrim(x); x != "" {
					out = append(out, x)
				}
			}
		}
		return out
	}
	f := azForm{srcs: list(p["sourceAddressPrefix"], p["sourceAddressPrefixes"]), ports: list(p["destinationPortRange"], p["destinationPortRanges"]), asgs: []map[string]any{}}
	for _, a := range jArr(p["sourceApplicationSecurityGroups"]) {
		if _, ok := jObj(a)["id"].(string); ok {
			f.asgs = append(f.asgs, jObj(a))
		}
	}
	for _, v := range list(p["destinationAddressPrefix"], p["destinationAddressPrefixes"]) {
		if v != "*" {
			f.dst = true
		}
	}
	if len(jArr(p["destinationApplicationSecurityGroups"])) > 0 {
		f.dst = true
	}
	sp := list(p["sourcePortRange"], p["sourcePortRanges"])
	for _, v := range sp {
		if v != "*" {
			f.sp = strings.Join(sp, ",")
			break
		}
	}
	return f
}

// azRange: "*", a port or a range: from, to (nil and nil for every port);
// ok false when it is none.
func azRange(s string) (from, to any, ok bool) {
	if s == "*" {
		return nil, nil, true
	}
	m := azSpanRe.FindStringSubmatch(s)
	if m == nil {
		return nil, nil, false
	}
	a := azDigits(m[1])
	b := a
	if m[2] != "" {
		b = azDigits(m[2])
	}
	if b > 65535 || b < a {
		return nil, nil, false
	}
	if a <= 1 && b == 65535 {
		return nil, nil, true
	}
	return a, b, true
}

func azDigits(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}

type azPlain struct {
	proto, src string
	from, to   any
	allow      bool
	prio       float64
}

// azPlainOf: what a rule lets in when it is one this card makes again:
// inbound, one address block, one port range, no destination or source
// port of its own. nil for any other: such a rule is shown and never
// changed.
func azPlainOf(p map[string]any) *azPlain {
	if p == nil || azLow(p["direction"]) != "inbound" {
		return nil
	}
	proto := azShow[azLow(p["protocol"])]
	f := azFormOf(p)
	if !azEdit[proto] || len(f.srcs) != 1 || len(f.asgs) > 0 || len(f.ports) > 1 || f.dst || f.sp != "" {
		return nil
	}
	src := ""
	if f.srcs[0] != "*" && strings.ToLower(f.srcs[0]) != "internet" {
		src = cloudCIDR46(f.srcs[0])
	}
	port := "*"
	if len(f.ports) > 0 {
		port = f.ports[0]
	}
	from, to, ok := azRange(port)
	if src == "" || !ok || (proto != "tcp" && proto != "udp" && from != nil) {
		return nil
	}
	return &azPlain{proto: proto, from: from, to: to, src: src, allow: azLow(p["access"]) == "allow", prio: jFin(p["priority"])}
}

// azHolds: a rule there that lets in what w would, and no less: allowed,
// the same protocol, ports and source, no limits of its own, and a priority
// as strong (a lower number).
func azHolds(p map[string]any, w *azPlain, prio float64) bool {
	a := azPlainOf(p)
	return a != nil && a.allow && a.proto == w.proto && a.src == w.src && a.from == w.from && a.to == w.to && a.prio <= prio
}

// azSource: "*" and Internet are anyone (shown as 0.0.0.0/0, never
// changed); another word is a service tag.
func azSource(s string) (string, string) {
	if s == "*" || strings.ToLower(s) == "internet" {
		return "0.0.0.0/0", "cidr"
	}
	if c := cloudCIDR46(s); c != "" {
		return c, "cidr"
	}
	if azWordRe.MatchString(s) {
		return cloudCut(s, 120), "tag"
	}
	return cloudCut(s, 120), "other"
}

// azShown: one row a source and a port range. A rule with several of
// either is shown, never changed: taking one row away would take the whole
// rule.
func azShown(r map[string]any) []any {
	p := jObj(r["properties"])
	f, word := azFormOf(p), azLow(p["protocol"])
	base := azShow[word]
	if base == "" {
		base = azNotWordRe.ReplaceAllString(word, "")
		if len(base) > 12 {
			base = base[:12]
		}
		if base == "" {
			base = "other"
		}
	}
	ranged := base == "tcp" || base == "udp" || base == "all"
	type src struct{ src, kind string }
	srcs := []src{}
	for _, s := range f.srcs {
		a, k := azSource(s)
		srcs = append(srcs, src{a, k})
	}
	for _, a := range f.asgs {
		id := a["id"].(string)
		srcs = append(srcs, src{cloudCut(id[strings.LastIndex(id, "/")+1:], 80), "group"})
	}
	if len(srcs) == 0 {
		srcs = append(srcs, src{"", "other"})
	}
	ports := f.ports
	if len(ports) == 0 {
		ports = []string{"*"}
	}
	lim := azPlainOf(p) == nil
	ref := "id:" + jText(r["name"], 80) + "~" + azMark(p)
	note, prio := jText(p["description"], 200), jFin(p["priority"])
	out := []any{}
	for _, s := range srcs {
		for _, pr := range ports {
			from, to, ok := azRange(pr)
			if !ok || !ranged {
				from, to = nil, nil
			}
			proto := base
			if base == "icmp" && s.kind == "cidr" && strings.Contains(s.src, ":") {
				proto = "icmp6"
			}
			row := map[string]any{"ref": ref, "proto": proto, "from": from, "to": to, "src": s.src, "kind": s.kind, "note": note}
			if azLow(p["access"]) == "deny" {
				row["deny"] = true
			}
			if prio != 0 {
				row["prio"] = prio
			}
			if f.sp != "" {
				row["sp"] = cloudCut(f.sp, 40)
			}
			if lim {
				row["lim"] = true
			}
			out = append(out, row)
		}
	}
	return out
}

// azRulesOf: a group's inbound rules as the card reads them, the strongest
// first.
func azRulesOf(g map[string]any) []any {
	inb := []map[string]any{}
	for _, r := range jArr(jObj(g["properties"])["securityRules"]) {
		o := jObj(r)
		if _, ok := o["name"].(string); ok && azLow(jObj(o["properties"])["direction"]) == "inbound" {
			inb = append(inb, o)
		}
	}
	sort.SliceStable(inb, func(a, b int) bool {
		return jFin(jObj(inb[a]["properties"])["priority"]) < jFin(jObj(inb[b]["properties"])["priority"])
	})
	out := []any{}
	for _, r := range inb {
		out = append(out, azShown(r)...)
	}
	return out
}

// azFirewall: each machine's security groups (the subnet's meets inbound
// traffic first, then the network interface's: layers) and their inbound
// rules.
func azFirewall(ctx context.Context, c *azCreds) map[string]any {
	now := restNow()
	s, f := azSession(ctx, c, "firewall")
	if f != nil {
		return f
	}
	sub := "/subscriptions/" + c.sub + "/providers/"
	var (
		ins            []*azIns
		count          int
		insMore        bool
		insF, vnF, ngF map[string]any
		vn, ng         []map[string]any
		vnMore         bool
		wg             sync.WaitGroup
	)
	wg.Add(3)
	go func() { defer wg.Done(); ins, count, insMore, insF = azMachines(s) }()
	go func() {
		defer wg.Done()
		vn, vnMore, vnF = s.pages(sub+"Microsoft.Network/virtualNetworks", "api-version="+azVNetwork)
	}()
	go func() {
		defer wg.Done()
		ng, _, ngF = s.pages(sub+"Microsoft.Network/networkSecurityGroups", "api-version="+azVNetwork)
	}()
	wg.Wait()
	if insF != nil {
		return insF
	}
	// each subnet's own security group, from the virtual networks that hold
	// the subnets
	subnetNSG := map[string]string{}
	if vnF == nil {
		for _, v := range vn {
			for _, snv := range jArr(jObj(v["properties"])["subnets"]) {
				sn := jObj(snv)
				if id, ok := sn["id"].(string); ok {
					g, _ := jObj(jObj(sn["properties"])["networkSecurityGroup"])["id"].(string)
					subnetNSG[strings.ToLower(id)] = g
				}
			}
		}
	}
	own := func(id any) []string {
		m := azID(azNSGIDRe, id)
		if m == nil || strings.ToLower(m[1]) != c.sub {
			return nil
		}
		return m
	}
	type set struct {
		id, name, err string
		of            []string
		rules         []any
	}
	sets, order := map[string]*set{}, []string{}
	// more: machines past those shown too, as a group's change reaches them
	// all the same
	more, partial := insMore || len(ins) > azMax, ""
	if vnF != nil {
		partial, _ = vnF["error"].(string)
	}
	shown := ins
	if len(shown) > azMax {
		shown = shown[:azMax]
	}
	type machine struct {
		o      map[string]any
		keys   []string
		layers [2][]string
	}
	ms := []*machine{}
	for _, i := range shown {
		m := &machine{keys: []string{}, layers: [2][]string{{}, {}}}
		on := func(id string, t int) {
			if own(id) == nil {
				return
			}
			k := strings.ToLower(id)
			cloudKeep(&m.keys, k)
			cloudKeep(&m.layers[t], k)
			if sets[k] == nil {
				sets[k] = &set{id: cloudCut(id, 400), of: []string{}, rules: []any{}}
				order = append(order, k)
			}
			cloudKeep(&sets[k].of, i.id)
		}
		for _, sn := range i.subnets {
			if g, has := subnetNSG[sn]; has {
				on(g, 0)
			} else if vnMore {
				more = true
			}
		}
		for _, id := range i.nsgs {
			on(id, 1)
		}
		m.o = map[string]any{"key": i.id, "name": i.name, "host": i.host, "state": i.state, "shape": i.typ, "ad": i.zone, "ip4": i.ip4, "ip6": i.ip6, "priv": i.priv}
		ms = append(ms, m)
	}
	byID := map[string]map[string]any{}
	if ngF == nil {
		for _, g := range ng {
			if id, ok := g["id"].(string); ok {
				byID[strings.ToLower(id)] = g
			}
		}
		// one the list did not carry (on a page not read) is read on its own
		left := []string{}
		for _, k := range order {
			if byID[k] == nil {
				left = append(left, k)
			}
		}
		if len(left) > azNSGReads {
			more = true
			left = left[:azNSGReads]
		}
		var mu sync.Mutex
		cloudEach(len(left), len(left), func(n int) {
			k := left[n]
			m := own(sets[k].id)
			r := s.calm("GET", azARM+"/subscriptions/"+c.sub+"/resourceGroups/"+jsEncOf(m[2])+"/providers/Microsoft.Network/networkSecurityGroups/"+jsEncOf(m[3])+"?api-version="+azVNetwork, nil, false, "")
			mu.Lock()
			defer mu.Unlock()
			if r.fail != nil {
				sets[k].err, _ = r.fail["error"].(string)
			} else {
				byID[k] = r.data()
			}
		})
	}
	out := []any{}
	for _, k := range order {
		st, g := sets[k], byID[k]
		st.name = ""
		if g != nil {
			st.name = jText(g["name"], 80)
		}
		if st.name == "" {
			st.name = cloudCut(own(st.id)[3], 80)
		}
		// the group's ID as the group itself writes it
		if g != nil && own(g["id"]) != nil && azLow(g["id"]) == k {
			st.id = jText(g["id"], 400)
		}
		if g != nil {
			st.rules = azRulesOf(g)
		} else if st.err == "" {
			st.err = "refused"
			if ngF != nil {
				st.err, _ = ngF["error"].(string)
			}
		}
		if st.err != "" && partial == "" {
			partial = st.err
		}
		o := map[string]any{"id": st.id, "kind": "nsg", "name": st.name, "of": st.of, "rules": st.rules}
		if st.err != "" {
			o["error"] = st.err
		}
		out = append(out, o)
	}
	machines := []any{}
	for _, m := range ms {
		ids := []string{}
		for _, k := range m.keys {
			ids = append(ids, sets[k].id)
		}
		layers := []any{}
		for _, t := range m.layers {
			l := []string{}
			for _, k := range t {
				l = append(l, sets[k].id)
			}
			layers = append(layers, l)
		}
		m.o["sets"], m.o["layers"] = ids, layers
		machines = append(machines, m.o)
	}
	return map[string]any{"ok": true, "region": "", "captured_at": now.Unix(), "machines": machines, "sets": out, "partial": partial, "count": count, "more": more}
}

// azRule: a rule from the card, as Create Or Update takes its properties
// (its priority is given when it is written); nil when it is not one this
// card makes. Azure filters no ICMP type, and ICMP is one protocol for IPv4
// and IPv6. A priority copied from another rule is kept when it is one
// Azure has (100 to 4096).
func azRule(raw json.RawMessage) map[string]any {
	x, ok := cloudRuleOf(raw)
	if !ok {
		return nil
	}
	proto, _ := x.Proto.(string)
	P := map[string]string{"tcp": "Tcp", "udp": "Udp", "icmp": "Icmp", "icmp6": "Icmp", "all": "*"}[proto]
	s, _ := x.Src.(string)
	src := cloudCIDR46(s)
	if P == "" || src == "" {
		return nil
	}
	port := "*"
	// no ports named is every port; ICMP and everything have none to name
	if !(x.From == nil && x.To == nil) {
		if proto != "tcp" && proto != "udp" {
			return nil
		}
		f, fok := jsPlus(x.From)
		t, tok := jsPlus(x.To)
		if !fok || !tok || !(f >= 1 && t >= f && t <= 65535) || f != math.Trunc(f) || t != math.Trunc(t) {
			return nil
		}
		switch {
		case f == 1 && t == 65535:
			port = "*"
		case f == t:
			port = jsNum(f)
		default:
			port = jsNum(f) + "-" + jsNum(t)
		}
	}
	if proto == "icmp" || proto == "icmp6" {
		if l, ok := x.Icmp.([]any); ok && len(l) > 0 && l[0] != nil {
			return nil
		}
	}
	r := map[string]any{"protocol": P, "sourceAddressPrefix": src, "sourcePortRange": "*", "destinationAddressPrefix": "*", "destinationPortRange": port, "access": "Allow", "direction": "Inbound"}
	if x.Prio != nil {
		if p, ok := jsPlus(x.Prio); ok && p >= 100 && p <= 4096 && p == math.Trunc(p) {
			r["priority"] = p
		}
	}
	// Azure holds a description to 140 characters
	note, _ := x.Note.(string)
	if n := cloudCut16(note, 140); n != "" {
		r["description"] = n
	}
	return r
}

// azAsRead: a rule as it goes back: as it was read, less what Azure keeps
// for itself.
func azAsRead(r map[string]any) map[string]any {
	o, p := map[string]any{}, map[string]any{}
	for k, v := range r {
		if k != "etag" && k != "type" && k != "properties" {
			o[k] = v
		}
	}
	for k, v := range jObj(r["properties"]) {
		if k != "provisioningState" {
			p[k] = v
		}
	}
	o["properties"] = p
	return o
}

// azChange: rules added to one network security group and others taken
// from it, in one write, or a refusal with nothing written. The group is
// read with its etag and written back whole under If-Match: a change made
// elsewhere in between is refused (changed). A new rule gets a name of its
// own (dash- and twelve hex digits) and the lowest priority from 100 that
// no inbound rule left holds; a copied rule its own when that one is free,
// else the next free after it. A rule to be taken is named by what it let
// in when it was read: one changed in place since is not taken (changed).
// When each rule asked for is there already or gone already, nothing is
// written.
func azChange(ctx context.Context, c *azCreds, set, kind string, add []json.RawMessage, remove []string) map[string]any {
	m := azNSGIDRe.FindStringSubmatch(set)
	if m == nil || strings.ToLower(m[1]) != c.sub || (kind != "" && kind != "nsg") || len(add)+len(remove) < 1 || len(add) > 50 || len(remove) > 50 {
		return cloudFail("bad-request")
	}
	want := make([]map[string]any, len(add))
	for i, a := range add {
		if want[i] = azRule(a); want[i] == nil {
			return cloudFail("bad-rule")
		}
	}
	named := make([][]string, len(remove))
	for i, r := range remove {
		if named[i] = azRefRe.FindStringSubmatch(r); named[i] == nil {
			return cloudFail("bad-request")
		}
	}
	s, f := azSession(ctx, c, "change")
	if f != nil {
		return f
	}
	u := azARM + "/subscriptions/" + c.sub + "/resourceGroups/" + jsEncOf(m[2]) + "/providers/Microsoft.Network/networkSecurityGroups/" + jsEncOf(m[3]) + "?api-version=" + azVNetwork
	g := s.calm("GET", u, nil, false, "")
	if g.fail != nil {
		return g.fail
	}
	nsg := g.data()
	etag, _ := nsg["etag"].(string)
	loc, _ := nsg["location"].(string)
	prv := nsg["properties"]
	pr := jObj(prv)
	rawRules, isList := pr["securityRules"].([]any)
	// a group that cannot go back as it was read is not written: no etag to
	// hold the write to, no location, or a rule that is not one
	okRules := isList
	all := []map[string]any{}
	for _, r := range rawRules {
		o := jObj(r)
		_, hasName := o["name"].(string)
		if o == nil || !hasName || jObj(o["properties"]) == nil {
			okRules = false
			break
		}
		all = append(all, o)
	}
	if !azEtagRe.MatchString(etag) || loc == "" || !jsObjLike(prv) || !okRules {
		return cloudFail("refused")
	}
	didAdd, didRm := make([]string, len(want)), make([]string, len(remove))
	out := map[int]bool{}
	here := []map[string]any{}
	for i, nm := range named {
		k := -1
		for n, r := range all {
			if strings.ToLower(r["name"].(string)) == strings.ToLower(nm[1]) {
				k = n
				break
			}
		}
		if k < 0 || out[k] {
			didRm[i] = "gone"
			continue
		}
		props := jObj(all[k]["properties"])
		if azMark(props) != nm[2] {
			return cloudFail("changed")
		}
		// one this card does not make again, or one that keeps out, is not one
		// it takes away
		if p := azPlainOf(props); p == nil || !p.allow {
			return cloudFail("bad-request")
		}
		out[k] = true
		here = append(here, props)
		didRm[i] = "removed"
	}
	stay := []map[string]any{}
	for k, r := range all {
		if !out[k] {
			stay = append(stay, r)
		}
	}
	// no two inbound rules may share a priority (outbound ones are counted
	// apart)
	inbound := []map[string]any{}
	taken := map[float64]bool{}
	for _, r := range stay {
		if azLow(jObj(r["properties"])["direction"]) == "inbound" {
			inbound = append(inbound, r)
			taken[jFin(jObj(r["properties"])["priority"])] = true
		}
	}
	fresh := []map[string]any{}
	for i, w := range want {
		wp := azPlainOf(w)
		wPrio, _ := w["priority"].(float64)
		// a copied rule keeps its priority or takes the next free after it
		prio := 0.0
		n := wPrio
		if n == 0 {
			n = 100
		}
		for ; prio == 0 && n <= 4096; n++ {
			if !taken[n] {
				prio = n
			}
		}
		if prio == 0 {
			return cloudFail("refused")
		}
		as := wPrio
		if as == 0 {
			as = prio
		}
		// a rule taken away and the same let back in, in one request, is not a
		// change this makes
		for _, p := range here {
			if azHolds(p, wp, as) {
				return cloudFail("bad-request")
			}
		}
		existed := false
		for _, r := range inbound {
			if azHolds(jObj(r["properties"]), wp, as) {
				existed = true
			}
		}
		for _, fr := range fresh {
			if azHolds(jObj(fr["properties"]), wp, as) {
				existed = true
			}
		}
		if existed {
			didAdd[i] = "existed"
			continue
		}
		taken[prio] = true
		props := map[string]any{"protocol": w["protocol"], "sourceAddressPrefix": w["sourceAddressPrefix"], "sourcePortRange": "*", "destinationAddressPrefix": "*",
			"destinationPortRange": w["destinationPortRange"], "access": "Allow", "priority": prio, "direction": "Inbound"}
		if d, ok := w["description"]; ok {
			props["description"] = d
		}
		fresh = append(fresh, map[string]any{"name": "", "properties": props})
		didAdd[i] = "added"
	}
	if len(fresh) == 0 && len(out) == 0 {
		return cloudTally(didAdd, didRm, nil)
	}
	names := map[string]bool{}
	for _, r := range all {
		names[strings.ToLower(r["name"].(string))] = true
	}
	for _, fr := range fresh {
		name := ""
		for name == "" || names[name] {
			name = "dash-" + hex.EncodeToString(gcpRand(6))
		}
		fr["name"] = name
		names[name] = true
	}
	// the group as the write takes it: its ID, location, tags and
	// flushConnection as read; its rules as read, less those taken, then the
	// new ones
	rules := []any{}
	for _, r := range stay {
		rules = append(rules, azAsRead(r))
	}
	for _, fr := range fresh {
		rules = append(rules, fr)
	}
	props := map[string]any{"securityRules": rules}
	body := map[string]any{"location": loc, "properties": props}
	if id, ok := nsg["id"].(string); ok {
		body["id"] = id
	}
	if t, ok := nsg["tags"].(map[string]any); ok {
		body["tags"] = t
	}
	if fc, ok := pr["flushConnection"].(bool); ok {
		props["flushConnection"] = fc
	}
	r := s.calm("PUT", u, body, false, etag)
	if r.fail != nil {
		return r.fail
	}
	// Azure takes the write at once and carries it out after: the group is
	// read again until it is no longer being updated. A write that failed is
	// said to have done nothing; one still being carried out when the reading
	// stops is taken as done.
	state := func(d azR) string { return azLow(jObj(d.data()["properties"])["provisioningState"]) }
	st := state(r)
	for k := 0; k < len(azSettle) && (st == "updating" || st == "creating"); k++ {
		cloudPause(ctx, time.Duration(azSettle[k])*restWait/900)
		again := s.call("GET", u, nil, false, "")
		if again.fail != nil {
			break
		}
		st = state(again)
	}
	if st == "failed" {
		for _, l := range [][]string{didAdd, didRm} {
			for i, v := range l {
				if v == "added" || v == "removed" {
					l[i] = ""
				}
			}
		}
		return cloudFailed(cloudFail("refused"), didAdd, didRm)
	}
	return cloudTally(didAdd, didRm, nil)
}
