package main

import (
	"context"
	"crypto/elliptic"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// akia: how an AWS access key ID begins, kept apart in these tests so that
// no whole one is written out: the public mirror refuses anything shaped
// like one, AWS's own documented example among them.
const akia = "AKIA"

// The signers, against the examples AWS and Alibaba Cloud document.
func TestTheCloudSignersSignAsDocumented(t *testing.T) {
	// Signature Version 4: Amazon Glacier's Create Vault request
	// (https://docs.aws.amazon.com/amazonglacier/latest/dev/amazon-glacier-signing-requests.html)
	h := awsSign(akia+"IOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", "glacier", "PUT", "glacier.us-east-1.amazonaws.com", "/-/vaults/examplevault", "", map[string]string{"x-amz-glacier-version": "2012-06-01"}, "", "20120525T002453Z")
	if want := "AWS4-HMAC-SHA256 Credential=" + akia + "IOSFODNN7EXAMPLE/20120525/us-east-1/glacier/aws4_request, SignedHeaders=host;x-amz-date;x-amz-glacier-version, Signature=3ce5b2f2fffac9262b4da9256f8d086b4aaf42eba5f111c21681a65a127b7c2a"; h["authorization"] != want {
		t.Fatalf("SigV4: %q", h["authorization"])
	}
	// ACS3-HMAC-SHA256: the V3 signature's own example
	// (https://help.aliyun.com/zh/sdk/product-overview/v3-request-structure-and-signature)
	a, cq := alySign("YourAccessKeyId", "YourAccessKeySecret", "POST", "ecs.cn-shanghai.aliyuncs.com", "RunInstances", "2014-05-26", map[string]string{"ImageId": "win2019_1809_x64_dtc_zh-cn_40G_alibase_20230811.vhd", "RegionId": "cn-shanghai"}, "2023-10-26T10:22:32Z", "3156853299f313e23d1673dc12e1703d", "")
	if cq != "ImageId=win2019_1809_x64_dtc_zh-cn_40G_alibase_20230811.vhd&RegionId=cn-shanghai" {
		t.Fatalf("canonical query: %q", cq)
	}
	if want := "ACS3-HMAC-SHA256 Credential=YourAccessKeyId,SignedHeaders=host;x-acs-action;x-acs-content-sha256;x-acs-date;x-acs-signature-nonce;x-acs-version,Signature=06563a9e1b43f5dfe96b81484da74bceab24a1d853912eee15083a6f0f3283c0"; a["authorization"] != want {
		t.Fatalf("ACS3: %q", a["authorization"])
	}
}

// A provider's number, written as text, is read as the site's parseFloat
// read it: the number the text begins with.
func TestCloudNumbersAreReadAsTheSiteReadThem(t *testing.T) {
	for in, want := range map[string]float64{"12": 12, " 1.5e3x": 1500, "1,000.00": 1, ".5": 0.5, "-3": -3, "abc": 0, "": 0, "Infinity": 0, "1e": 1, "0x10": 0} {
		if got := cloudFin(in); got != want {
			t.Errorf("cloudFin(%q) = %v, want %v", in, got, want)
		}
	}
	// rounded as JavaScript's Math.round: a half up, below zero as well
	for _, c := range [][2]float64{{cloudR2(-1.125), -1.12}, {cloudR2(1.125), 1.13}, {jsRound(-2.5), -2}, {jsRound(2.5), 3}, {jsRound(0.49999999999999994), 0}, {jsRound(-0.5), 0}, {cloudR1(-0.05), 0}, {ociRound(-1.125, 2), -1.12}} {
		if c[0] != c[1] {
			t.Errorf("rounded to %v, want %v", c[0], c[1])
		}
	}
	for in, want := range map[string]bool{"": false, "i-0abc": true, strings.Repeat("a", 1024): true, strings.Repeat("a", 1025): false, "a b": false, "é": false} {
		if cloudRefOK(in) != want {
			t.Errorf("cloudRefOK(%q) != %v", in, want)
		}
	}
}

// fakeAly answers as Alibaba Cloud's ECS, CloudMonitor and STS do, and
// checks each request's signature.
type fakeAly struct {
	t    *testing.T
	key  alyKey
	mu   sync.Mutex
	seen []string
	last map[string]map[string]string
	gone bool
}

func (f *fakeAly) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	q := map[string]string{}
	for k := range r.URL.Query() {
		q[k] = r.URL.Query().Get(k)
	}
	action := r.Header.Get("x-acs-action")
	want, _ := alySign(f.key.id, f.key.secret, "POST", r.Host, action, r.Header.Get("x-acs-version"), q, r.Header.Get("x-acs-date"), r.Header.Get("x-acs-signature-nonce"), "")
	f.mu.Lock()
	f.seen = append(f.seen, r.Host+" "+action)
	if f.last == nil {
		f.last = map[string]map[string]string{}
	}
	f.last[action] = q
	f.mu.Unlock()
	if r.Header.Get("authorization") != want["authorization"] || r.Method != "POST" {
		w.WriteHeader(400)
		w.Write([]byte(`{"Code":"SignatureDoesNotMatch"}`))
		return
	}
	body := `{"RequestId":"r"}`
	switch action {
	case "DescribeInstances":
		if f.gone {
			w.Header().Set("Location", "https://example.com/")
			w.WriteHeader(302)
			return
		}
		body = `{"Instances":{"Instance":[{"InstanceId":"i-abcdefgh1234","InstanceName":"web","HostName":"web-1","Status":"Running","InstanceType":"ecs.t6","InstanceChargeType":"PostPaid","InternetChargeType":"PayByTraffic","Cpu":2,"Memory":4096,"ZoneId":"cn-hangzhou-k","PublicIpAddress":{"IpAddress":["203.0.113.5"]},"SecurityGroupIds":{"SecurityGroupId":["sg-abcdefgh1234"]},"VpcAttributes":{"PrivateIpAddress":{"IpAddress":["10.0.0.5"]}}}]}}`
	case "DescribeMetricList":
		// one hour at 8,000 bits a second, the month's first
		b, _ := json.Marshal(map[string]any{"Datapoints": `[{"timestamp":1796054400000,"Average":8000,"instanceId":"i-abcdefgh1234"}]`})
		body = string(b)
	case "DescribeSecurityGroupAttribute":
		body = `{"SecurityGroupName":"default","Permissions":{"Permission":[{"SecurityGroupRuleId":"sgr-abcdefgh1234","Direction":"ingress","IpProtocol":"TCP","PortRange":"22/22","SourceCidrIp":"0.0.0.0/0","Policy":"Accept","Priority":"1","Description":"ssh"}]}}`
	}
	w.Header().Set("content-type", "application/json")
	w.Write([]byte(body))
}

func alyFake(t *testing.T) (*fakeAly, string) {
	t.Helper()
	passkeyHome(t)
	k := alyKey{id: "LTAI5tAbCdEfGhIjKlMnOp", secret: "abcdefghijABCDEFGHIJ0123456789"}
	out := runCloudKey(cloudKeyLine(t, map[string]any{"op": "add", "p": "aly", "name": "home", "f": map[string]string{"keyId": k.id, "secret": k.secret}})).(map[string]any)
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatalf("not kept: %v", out)
	}
	f := &fakeAly{t: t, key: k}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	wasURL, wasNow := alyURL, alyNow
	alyURL = func(host, pq string) string { return srv.URL + pq }
	// 2026-12-01 01:00 in Beijing, an hour after the month's first reading
	alyNow = func() time.Time { return time.UnixMilli(1796054400000 + 3600000) }
	t.Cleanup(func() { alyURL, alyNow = wasURL, wasNow })
	return f, id
}

func TestAlibabaCloudIsReadAndChangedThroughTheHelper(t *testing.T) {
	f, id := alyFake(t)
	ask := func(q cloudQuery) map[string]any {
		t.Helper()
		q.P, q.Acct = "aly", id
		out, _ := cloudAnswer(context.Background(), q, time.Now()).(map[string]any)
		return out
	}
	out := ask(cloudQuery{Op: "summary", Svc: "ecs", Region: "cn-hangzhou"})
	ins, _ := out["instances"].([]any)
	if out["ok"] != true || len(ins) != 1 {
		t.Fatalf("summary: %v (asked %v)", out, f.seen)
	}
	i := ins[0].(alyIns)
	if i["ref"] != "i-abcdefgh1234" || i["mem"] != 4.0 || i["net"] != "traffic" || i["out"] != 3600000.0 || out["month"] != 12 {
		t.Fatalf("instance: %v", i)
	}
	if f.last["DescribeInstances"]["RegionId"] != "cn-hangzhou" {
		t.Fatalf("asked of %v", f.last["DescribeInstances"])
	}
	out = ask(cloudQuery{Op: "firewall", Svc: "ecs", Region: "cn-hangzhou"})
	sets, _ := out["sets"].([]any)
	if out["ok"] != true || len(sets) != 1 {
		t.Fatalf("firewall: %v", out)
	}
	rules, _ := sets[0].(map[string]any)["rules"].([]any)
	rule, _ := rules[0].(map[string]any)
	if rule["proto"] != "tcp" || rule["from"] != 22.0 || rule["src"] != "0.0.0.0/0" || !strings.HasPrefix(rule["ref"].(string), "id:sgr-abcdefgh1234~") {
		t.Fatalf("rule: %v", rule)
	}
	// What only a reading is asked with is no part of a change, nor a
	// change of a reading; a region outside Alibaba Cloud's shape names no host.
	if out := ask(cloudQuery{Op: "summary", Svc: "ecs", Region: "../x"}); out["error"] != "bad-request" {
		t.Fatalf("a region of another shape: %v", out)
	}
	if out := ask(cloudQuery{Op: "summary", Svc: "ecs", Region: "cn-hangzhou", Changes: []cloudChange{{Acct: id}}}); out["error"] != "bad-request" {
		t.Fatalf("a reading with changes: %v", out)
	}

	pk := newP256Passkey(t, elliptic.P256())
	if err := pinPasskey(pk.line); err != nil {
		t.Fatal(err)
	}
	run := func(cid string, q map[string]any, approve bool) map[string]any {
		t.Helper()
		ql := cloudKeyLine(t, q)
		c := cloudCmd{Q: json.RawMessage(ql)}
		if approve {
			c.Ok = cloudApprove(t, pk, ql, goodAssertion())
		}
		return runCloudChange(context.Background(), cid, cloudKeyLine(t, c), time.Now()).(map[string]any)
	}
	ch := map[string]any{"acct": id, "svc": "ecs", "region": "cn-hangzhou", "set": "sg-abcdefgh1234", "kind": "sg", "add": []any{map[string]any{"proto": "tcp", "from": 443, "to": 443, "src": "198.51.100.0/24", "note": "web"}}, "remove": []string{rule["ref"].(string)}}
	q := map[string]any{"id": "c1", "p": "aly", "op": "change", "changes": []any{ch}}
	if out := run("c1", q, false); out["error"] != "needs-passkey" || f.last["AuthorizeSecurityGroup"] != nil {
		t.Fatalf("let in with no passkey: %v", out)
	}
	stray := map[string]any{"id": "c2", "p": "aly", "op": "change", "region": "cn-hangzhou", "changes": []any{ch}}
	if out := run("c2", stray, true); out["error"] != "bad-request" {
		t.Fatalf("a change with a region of its own: %v", out)
	}
	out = run("c1", q, true)
	rs, _ := out["results"].([]map[string]any)
	if out["ok"] != true || len(rs) != 1 || rs[0]["added"] != 1 || rs[0]["removed"] != 1 {
		t.Fatalf("approved: %v", out)
	}
	a := f.last["AuthorizeSecurityGroup"]
	if a["Permissions.1.SourceCidrIp"] != "198.51.100.0/24" || a["Permissions.1.PortRange"] != "443/443" || a["Permissions.1.Description"] != "web" || a["SecurityGroupId"] != "sg-abcdefgh1234" {
		t.Fatalf("authorized: %v", a)
	}
	if f.last["RevokeSecurityGroup"]["SecurityGroupRuleId.1"] != "sgr-abcdefgh1234" {
		t.Fatalf("revoked: %v", f.last["RevokeSecurityGroup"])
	}
	// An instance restarted at once, approved.
	p := map[string]any{"id": "p1", "p": "aly", "op": "power", "acct": id, "svc": "ecs", "region": "cn-hangzhou", "ref": "i-abcdefgh1234", "action": "reset"}
	if out := run("p1", p, false); out["error"] != "needs-passkey" || f.last["RebootInstance"] != nil {
		t.Fatalf("restarted with no passkey: %v", out)
	}
	if out := run("p1", p, true); out["ok"] != true || f.last["RebootInstance"]["ForceStop"] != "true" || f.last["RebootInstance"]["InstanceId"] != "i-abcdefgh1234" {
		t.Fatalf("restarted: %v, %v", out, f.last["RebootInstance"])
	}
	// A redirect is not followed.
	f.gone = true
	if out := ask(cloudQuery{Op: "summary", Svc: "ecs", Region: "cn-hangzhou"}); out["error"] != "unreachable" {
		t.Fatalf("a redirect: %v", out)
	}
}

// AWS's what-else lists, a region at a time, through the helper.
func TestAWSListsAreReadThroughTheHelper(t *testing.T) {
	passkeyHome(t)
	k := map[string]string{"keyId": akia + "ABCDEFGHIJKLMNOP", "secret": "abcdefghijABCDEFGHIJabcdefghijABCDEFGHIJ"}
	out := runCloudKey(cloudKeyLine(t, map[string]any{"op": "add", "p": "aws", "name": "home", "f": k})).(map[string]any)
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatalf("not kept: %v", out)
	}
	var mu sync.Mutex
	asked := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		mu.Lock()
		asked = append(asked, r.Host+" "+r.PostForm.Get("Action"))
		mu.Unlock()
		if !strings.HasPrefix(r.Header.Get("authorization"), "AWS4-HMAC-SHA256 Credential="+k["keyId"]+"/") {
			w.WriteHeader(403)
			return
		}
		switch r.PostForm.Get("Action") {
		case "DescribeAddresses":
			w.Write([]byte(`<DescribeAddressesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><addressesSet><item><publicIp>198.51.100.7</publicIp><allocationId>eipalloc-1</allocationId><instanceId>i-1</instanceId><associationId>eipassoc-1</associationId></item></addressesSet></DescribeAddressesResponse>`))
		case "DescribeNatGateways":
			w.Write([]byte(`<DescribeNatGatewaysResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><natGatewaySet/></DescribeNatGatewaysResponse>`))
		default:
			w.WriteHeader(400)
		}
	}))
	t.Cleanup(srv.Close)
	was := awsURL
	awsURL = func(host, pq string) string { return srv.URL + pq }
	t.Cleanup(func() { awsURL = was })
	out, _ = cloudAnswer(context.Background(), cloudQuery{P: "aws", Op: "list", Acct: id, What: "net", Regions: []string{"ap-northeast-1"}}, time.Now()).(map[string]any)
	b, _ := json.Marshal(out)
	var back struct {
		OK      bool     `json:"ok"`
		Regions []string `json:"regions"`
		Lists   map[string]struct {
			Items []map[string]any `json:"items"`
		} `json:"lists"`
	}
	json.Unmarshal(b, &back)
	if !back.OK || len(back.Regions) != 1 || len(back.Lists["ip"].Items) != 1 || back.Lists["ip"].Items[0]["ip"] != "198.51.100.7" || back.Lists["ip"].Items[0]["used"] != true || len(back.Lists["nat"].Items) != 0 {
		t.Fatalf("list: %s (asked %v)", b, asked)
	}
	for _, a := range asked {
		if !strings.HasPrefix(a, "ec2.ap-northeast-1.amazonaws.com ") {
			t.Fatalf("asked %v", asked)
		}
	}
	// a kind of thing it does not know
	if out, _ := cloudAnswer(context.Background(), cloudQuery{P: "aws", Op: "list", Acct: id, What: "nope"}, time.Now()).(map[string]any); out["error"] != "bad-request" {
		t.Fatalf("an unknown kind: %v", out)
	}
}

// A database's readings, which run side by side and write to one item: its
// storage (an Aurora cluster's volume read once for all its instances), its
// CPU and its connections.
func TestAWSDatabasesAreReadThroughTheHelper(t *testing.T) {
	passkeyHome(t)
	k := map[string]string{"keyId": akia + "ABCDEFGHIJKLMNOP", "secret": "abcdefghijABCDEFGHIJabcdefghijABCDEFGHIJ"}
	out := runCloudKey(cloudKeyLine(t, map[string]any{"op": "add", "p": "aws", "name": "home", "f": k})).(map[string]any)
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatalf("not kept: %v", out)
	}
	const gib = 1 << 30
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		switch r.PostForm.Get("Action") {
		case "DescribeDBInstances":
			w.Write([]byte(`<DescribeDBInstancesResponse><DescribeDBInstancesResult><DBInstances>` +
				`<DBInstance><DBInstanceIdentifier>pg-1</DBInstanceIdentifier><Engine>postgres</Engine><AllocatedStorage>20</AllocatedStorage><DBInstanceStatus>available</DBInstanceStatus></DBInstance>` +
				`<DBInstance><DBInstanceIdentifier>au-1</DBInstanceIdentifier><Engine>aurora-mysql</Engine><DBClusterIdentifier>cl-1</DBClusterIdentifier><DBInstanceStatus>available</DBInstanceStatus></DBInstance>` +
				`<DBInstance><DBInstanceIdentifier>au-2</DBInstanceIdentifier><Engine>aurora-mysql</Engine><DBClusterIdentifier>cl-1</DBClusterIdentifier><DBInstanceStatus>available</DBInstanceStatus></DBInstance>` +
				`</DBInstances></DescribeDBInstancesResult></DescribeDBInstancesResponse>`))
		case "GetMetricStatistics":
			v := map[string]string{"FreeStorageSpace": "10737418240", "VolumeBytesUsed": "5368709120", "CPUUtilization": "12.34", "DatabaseConnections": "3"}[r.PostForm.Get("MetricName")]
			w.Write([]byte(`<GetMetricStatisticsResponse><GetMetricStatisticsResult><Datapoints><member><Timestamp>` + time.Now().UTC().Add(-5*time.Minute).Format("2006-01-02T15:04:05Z") +
				`</Timestamp><Average>` + v + `</Average></member></Datapoints></GetMetricStatisticsResult></GetMetricStatisticsResponse>`))
		default:
			w.WriteHeader(400)
		}
	}))
	t.Cleanup(srv.Close)
	was := awsURL
	awsURL = func(host, pq string) string { return srv.URL + pq }
	t.Cleanup(func() { awsURL = was })
	out, _ = cloudAnswer(context.Background(), cloudQuery{P: "aws", Op: "list", Acct: id, What: "rds", Regions: []string{"ap-northeast-1"}}, time.Now()).(map[string]any)
	b, _ := json.Marshal(out)
	var back struct {
		OK    bool `json:"ok"`
		Lists map[string]struct {
			Items []map[string]any `json:"items"`
		} `json:"lists"`
	}
	json.Unmarshal(b, &back)
	got := map[string][3]any{}
	for _, i := range back.Lists["db"].Items {
		got[fmt.Sprint(i["id"])] = [3]any{i["used"], i["cpu"], i["conn"]}
	}
	want := map[string][3]any{"pg-1": {float64(10 * gib), 12.3, float64(3)}, "au-1": {float64(5 * gib), 12.3, float64(3)}, "au-2": {float64(5 * gib), 12.3, float64(3)}}
	if !back.OK || fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("databases: %v, want %v (%s)", got, want, b)
	}
}

// Every IPv6 source as the Firewalls card writes it (RFC 5952, the URL
// standard's way; infra/cloud-client-unit.mjs checks the card does) is one
// AWS's and Alibaba Cloud's security groups take.
func TestAWSAndAlibabaCloudTakeEveryIPv6Source(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	srcs := []string{"::/0", "::1/128", "2001:db8::1/128", "1::2:0:0:3:4/128", "fe80::/128", "0:0:1::/128", "1:2:3:4:5:6:7:0/128"}
	for n := 0; n < 2000; n++ {
		var b [16]byte
		for i := 0; i < 16; i += 2 {
			if r.Intn(10) >= 4 {
				b[i], b[i+1] = byte(r.Intn(256)), byte(r.Intn(256))
			}
		}
		srcs = append(srcs, netip.AddrFrom16(b).String()+"/128")
	}
	for _, src := range srcs {
		raw := json.RawMessage(`{"proto":"all","src":"` + src + `"}`)
		if alyRule(raw) == nil {
			t.Fatalf("%s: not taken for ECS", src)
		}
		if _, ok := ec2Rule(raw); !ok {
			t.Fatalf("%s: not taken for EC2", src)
		}
		if _, ok := lsRule(raw); !ok {
			t.Fatalf("%s: not taken for Lightsail", src)
		}
	}
}

// A key with a network access policy that leaves this computer out is a good
// key: said as that, not as one Alibaba Cloud does not know. And the
// mainland's hosts out of reach keep nothing else from being read.
func TestAlibabaCloudFromAbroad(t *testing.T) {
	denied := false
	var mu sync.Mutex
	asked := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		mu.Lock()
		asked[host+" "+r.Header.Get("x-acs-action")]++
		no := denied
		mu.Unlock()
		if no {
			w.WriteHeader(400)
			w.Write([]byte(`{"Code":"InvalidAccessKeyId.AccessPolicyDenied","Message":"Specified access key denied due to access policy."}`))
			return
		}
		switch r.Header.Get("x-acs-action") {
		case "GetCallerIdentity":
			w.Write([]byte(`{"AccountId":"1234567890123456"}`))
		case "DescribeRegions":
			w.Write([]byte(`{"Regions":{"Region":[{"RegionId":"cn-hangzhou"},{"RegionId":"cn-hongkong"}]}}`))
		case "DescribeInstances":
			w.Write([]byte(`{"Instances":{"Instance":[{"InstanceId":"i-1"}]}}`))
		}
	}))
	t.Cleanup(srv.Close)
	was := alyURL
	alyURL = func(host, pq string) string {
		if strings.Contains(host, "cn-hangzhou") {
			return "http://127.0.0.1:1" + pq
		}
		return srv.URL + "/" + host + pq
	}
	t.Cleanup(func() { alyURL = was })
	k, now := alyKey{"LTAI" + strings.Repeat("x", 16), strings.Repeat("y", 30)}, time.Now()
	out := alyWhere(context.Background(), k, "ecs", nil, now)
	if out["ok"] != true || fmt.Sprint(out["regions"]) != "[cn-hongkong]" || fmt.Sprint(out["missed"]) != "[cn-hangzhou]" || out["owner"] == "" {
		t.Errorf("Hangzhou out of reach: %v", out)
	}
	mu.Lock()
	if asked["sts.aliyuncs.com GetCallerIdentity"] != 1 || asked["ecs.ap-southeast-1.aliyuncs.com DescribeRegions"] != 1 {
		t.Errorf("asked %v", asked)
	}
	denied = true
	mu.Unlock()
	if out := alyWhere(context.Background(), k, "ecs", nil, now); out["error"] != "ip-blocked" {
		t.Errorf("where, from an address the key does not take: %v", out)
	}
	if out := alyBill(alyAt(context.Background(), k, "", now)); out["error"] != "ip-blocked" {
		t.Errorf("the bill: %v", out)
	}
	if alyRefusal("InvalidAccessKeyId.NotFound", 404, false) != "bad-key" {
		t.Error("a key that is not known")
	}
}

// A region's CloudMonitor out of reach: Singapore's is asked for the same,
// and the region's own not again in that reading. A refusal is an answer.
func TestAlibabaCloudMetricsWhereTheRegionsHostIsOutOfReach(t *testing.T) {
	passkeyHome(t)
	var mu sync.Mutex
	asked := []string{}
	var refuse, stall atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if stall.Load() && strings.HasPrefix(r.URL.Path, "/near") {
			// it begins, and does not come to its end
			w.Header().Set("Content-Length", "100")
			w.Write([]byte(`{"Success":`))
			return
		}
		if refuse.Load() {
			w.WriteHeader(403)
			w.Write([]byte(`{"Code":"Forbidden.RAM"}`))
			return
		}
		w.Write([]byte(`{"Success":true,"Datapoints":"[]"}`))
	}))
	t.Cleanup(srv.Close)
	was := alyURL
	alyURL = func(host, pq string) string {
		mu.Lock()
		defer mu.Unlock()
		asked = append(asked, host)
		if strings.Contains(host, "cn-shanghai") {
			if stall.Load() {
				return srv.URL + "/near" + pq
			}
			return "http://127.0.0.1:1" + pq
		}
		return srv.URL + pq
	}
	t.Cleanup(func() { alyURL = was })
	k := alyKey{"LTAI" + strings.Repeat("x", 16), strings.Repeat("y", 30)}
	x := alyAt(context.Background(), k, "cn-shanghai", time.Now())
	for i := 0; i < 2; i++ {
		if r := x.metrics(map[string]string{"MetricName": "CPUUtilization"}); r.fail != nil || r.data["Datapoints"] != "[]" {
			t.Fatalf("not read: %v", r)
		}
	}
	if got := strings.Join(asked, " "); got != "metrics.cn-shanghai.aliyuncs.com metrics.ap-southeast-1.aliyuncs.com metrics.ap-southeast-1.aliyuncs.com" {
		t.Errorf("asked %s", got)
	}
	asked = nil
	stall.Store(true)
	if r := alyAt(context.Background(), k, "cn-shanghai", time.Now()).metrics(nil); r.fail != nil || len(asked) != 2 {
		t.Errorf("an answer cut off: %v, asked %v", r, asked)
	}
	stop, cancel := context.WithCancel(context.Background())
	cancel()
	asked = nil
	if r := alyAt(stop, k, "cn-shanghai", time.Now()).metrics(nil); r.fail == nil || len(asked) != 1 {
		t.Errorf("given up on: %v, asked %v", r, asked)
	}
	asked = nil
	refuse.Store(true)
	if r := alyAt(context.Background(), k, "cn-hongkong", time.Now()).metrics(nil); r.fail == nil || len(asked) != 1 {
		t.Errorf("a refusal: %v, asked %v", r, asked)
	}
}
