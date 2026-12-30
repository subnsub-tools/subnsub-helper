package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// cloudFreeAt fixes the month the free requests are counted in.
func cloudFreeAt(t *testing.T, at time.Time) func(time.Time) {
	t.Helper()
	was := cloudFreeNow
	cloudFreeNow, cloudFreeFiled, cloudFree.path = func() time.Time { return at }, true, ""
	t.Cleanup(func() { cloudFreeNow, cloudFreeFiled, cloudFree.path = was, false, "" })
	return func(d time.Time) { at = d }
}

// No more than a tenth of what is free is asked for in a month, over a start
// too; the next month begins anew, and a clock put back finds what was used;
// what is not metered is not counted.
func TestCloudFreeRequestsStopAtATenth(t *testing.T) {
	passkeyHome(t)
	dec, jan := time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC), time.Date(2027, 1, 1, 0, 0, 1, 0, time.UTC)
	at := cloudFreeAt(t, dec)
	for p, most := range cloudFreeMost {
		if most > 100_000 {
			t.Errorf("%s: %d of a million", p, most)
		}
	}
	used := func(p string) int64 { return cloudFree.used[cloudFreeMonth()][p] }
	if !cloudFreeTake("aws", 99_990) || !cloudFreeTake("aws", 10) || cloudFreeTake("aws", 1) {
		t.Fatal("the last of them")
	}
	if !cloudFreeTake("az", 1) || !cloudFreeTake("vul", 1<<40) {
		t.Fatal("another provider's were used up with them")
	}
	again := func() { cloudFree.path = "" }
	again()
	if cloudFreeTake("aws", 1) {
		t.Fatal("a start found some more")
	}
	// the file runs ahead: a start may give up a few, never find some
	if !cloudFreeTake("gcp", 1200) {
		t.Fatal("gcp")
	}
	again()
	cloudFreeTake("gcp", 0)
	if n := used("gcp"); n < 1200 || n > 1200+cloudFreeStep {
		t.Fatalf("after a start: %d", n)
	}
	// what an answer turned out to have is counted, past the last of them too
	cloudFreeAdd("gcp", 200_000)
	if cloudFreeTake("gcp", 1) {
		t.Fatal("over, and asked again")
	}
	at(jan)
	if !cloudFreeTake("aws", 1) || used("aws") != 1 {
		t.Fatal("a new month")
	}
	at(dec)
	if cloudFreeTake("aws", 1) {
		t.Fatal("a clock put back found some more")
	}
	again()
	if cloudFreeTake("aws", 1) {
		t.Fatal("...and a start after that")
	}
	for m := 2; m < 9; m++ {
		at(time.Date(2027, time.Month(m), 1, 0, 0, 1, 0, time.UTC))
		cloudFreeTake("aws", 1)
	}
	if len(cloudFree.kept) != cloudFreeMonths || cloudFree.kept["2027-08"]["aws"] == 0 {
		t.Fatalf("the months kept: %v", cloudFree.kept)
	}
}

// Where the count cannot be read, or written down, nothing is asked that it
// counts.
func TestCloudFreeRequestsThatCannotBeCounted(t *testing.T) {
	passkeyHome(t)
	cloudFreeAt(t, time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC))
	file := filepath.Join(configDir(), cloudFreeFile)
	os.MkdirAll(configDir(), 0o700)
	os.WriteFile(file, []byte(`{"v":1,"months":{"2026-1`), 0o600)
	if cloudFreeTake("aws", 1) {
		t.Error("a file cut short")
	}
	os.Remove(file)
	if !cloudFreeTake("aws", 1) {
		t.Error("no file yet")
	}
	cloudFree.path = ""
	os.Remove(file)
	os.MkdirAll(filepath.Join(file, "x"), 0o700)
	if cloudFreeTake("aws", 1) {
		t.Error("a file that cannot be read")
	}
	os.RemoveAll(file)
	cloudFreeTake("aws", 0)
	os.MkdirAll(filepath.Join(file, "x"), 0o700)
	if cloudFreeTake("aws", cloudFreeStep*4) {
		t.Error("a file that cannot be written")
	}
	os.RemoveAll(file)
	if !cloudFreeTake("aws", 1) {
		t.Error("written again")
	}
}

// With none left, a request that would be charged for is not sent, and the
// rest is asked for as before.
func TestCloudFreeRequestsUsedUpAreNotSent(t *testing.T) {
	passkeyHome(t)
	cloudFreeAt(t, time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC))
	for p, most := range cloudFreeMost {
		cloudFreeTake(p, most)
	}
	sent := make(chan string, 64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { sent <- r.Host + r.URL.Path; w.Write([]byte("{}")) }))
	t.Cleanup(srv.Close)
	wasAWS, wasAly := awsURL, alyURL
	awsURL = func(host, pq string) string { return srv.URL + pq }
	alyURL = func(host, pq string) string { return srv.URL + pq }
	t.Cleanup(func() { awsURL, alyURL = wasAWS, wasAly })
	f := withREST(t, func(s restSeen) (int, string, map[string]string) { return 200, "{}", nil })
	now := time.Now()
	if got, why := ec2Readings(awsAt(context.Background(), awsKey{"id", "secret"}, "us-east-1", now, time.Second), "i-1", nil); len(got) != 0 || why != "free-used" {
		t.Errorf("AWS: %v %q", got, why)
	}
	if r := (&alyX{ctx: context.Background(), region: "cn-hongkong", now: now}).call("metrics.cn-hongkong.aliyuncs.com", "2019-01-01", "DescribeMetricList", map[string]string{}, time.Second, false); r.fail["error"] != "free-used" {
		t.Errorf("Alibaba Cloud: %v", r.fail)
	}
	if r := (&azS{ctx: context.Background()}).call("GET", azARM+"/x/providers/Microsoft.Insights/metrics?a=b", nil, false, ""); r.fail["error"] != "free-used" {
		t.Errorf("Azure: %v", r.fail)
	}
	if _, r := (&gcpX{ctx: context.Background()}).api("GET", gcpMonitoring+"p/timeSeries?a=b", nil, false); r["error"] != "free-used" {
		t.Errorf("Google Cloud: %v", r)
	}
	if r := (&ociSigner{region: "us-sanjose-1"}).call(context.Background(), "POST", "telemetry", "/x", nil, nil); r.Fail == nil || r.Fail.Error != "free-used" {
		t.Errorf("Oracle Cloud: %v", r.Fail)
	}
	if len(sent) > 0 || len(f.all()) > 0 {
		t.Fatalf("sent all the same: %d, %d", len(sent), len(f.all()))
	}
	awsAt(context.Background(), awsKey{"id", "secret"}, "us-east-1", now, time.Second).query("ec2", "DescribeRegions", map[string]string{})
	if len(sent) != 1 {
		t.Errorf("what is not metered: %d requests", len(sent))
	}
}

// Google counts the time series it returns, not the requests.
func TestGoogleCloudTimeSeriesAreCounted(t *testing.T) {
	passkeyHome(t)
	cloudFreeAt(t, time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC))
	withREST(t, func(s restSeen) (int, string, map[string]string) { return 200, `{"timeSeries":[{},{},{}]}`, nil })
	x := &gcpX{ctx: context.Background()}
	x.api("GET", gcpMonitoring+"p/timeSeries?a=b", nil, false)
	x.calmRaw(gcpMonitoring+"p/timeSeries?a=b", gcpWhy)
	if n := cloudFree.used["2026-12"]["gcp"]; n != 6 {
		t.Errorf("%d counted, want 6", n)
	}
}

// What is charged for by the request is nowhere in this helper.
func TestNothingChargedForIsAsked(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	paid := regexp.MustCompile(`"ce\.|GetCostAndUsage|GetCostForecast|"GetMetricData"|"GetMetricWidgetImage"|"GetInsightRuleReport"|"s3\.[a-z0-9-]+\.amazonaws|ListAllMyBuckets`)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil || strings.HasSuffix(f, "_test.go") {
			continue
		}
		if m := paid.Find(b); m != nil {
			t.Errorf("%s: %s", f, m)
		}
	}
	// a page from before asks for the bill: refused, and nothing is sent
	passkeyHome(t)
	sent := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { sent++ }))
	t.Cleanup(srv.Close)
	was := awsURL
	awsURL = func(host, pq string) string { return srv.URL + pq }
	t.Cleanup(func() { awsURL = was })
	out := runCloudKey(cloudKeyLine(t, map[string]any{"op": "add", "p": "aws", "name": "home",
		"f": map[string]string{"keyId": akia + "ABCDEFGHIJKLMNOP", "secret": "abcdefghijABCDEFGHIJabcdefghijABCDEFGHIJ"}})).(map[string]any)
	if out["free"] != true {
		t.Errorf("the list of keys: %v", out)
	}
	if r := cloudAnswer(context.Background(), cloudQuery{P: "aws", Op: "bill", Acct: out["id"].(string), Not: []string{"a"}}, time.Now()).(map[string]any); r["error"] != "bad-request" || sent != 0 {
		t.Errorf("the bill: %v, %d sent", r, sent)
	}
}

// An account's buckets, by what CloudWatch has measured of them in each
// region: S3 is asked nothing.
func TestAWSBucketsAreReadFromCloudWatch(t *testing.T) {
	passkeyHome(t)
	metric := func(b, c string) string {
		return `<member><MetricName>BucketSizeBytes</MetricName><Namespace>AWS/S3</Namespace><Dimensions><member><Name>StorageType</Name><Value>` + c + `</Value></member><member><Name>BucketName</Name><Value>` + b + `</Value></member></Dimensions></member>`
	}
	var mu sync.Mutex
	var first string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f := r.PostForm
		mu.Lock()
		defer mu.Unlock()
		here := regexp.MustCompile(`/([a-z0-9-]+)/monitoring/`).FindStringSubmatch(r.Header.Get("Authorization"))
		if here == nil {
			t.Errorf("asked %s", r.Header.Get("Authorization"))
			return
		}
		switch f.Get("Action") {
		case "ListMetrics":
			body, next := "", ""
			switch {
			case here[1] == "us-east-1" && f.Get("NextToken") == "":
				first, next = metric("big", "StandardStorage")+metric("big", "GlacierStorage"), "<NextToken>more</NextToken>"
				body = first
			case here[1] == "us-east-1":
				body = metric("big", "StandardIAStorage") + metric("logs", "StandardStorage")
			case here[1] == "eu-west-1":
				body = metric("eu", "StandardStorage")
			}
			w.Write([]byte("<ListMetricsResponse><ListMetricsResult><Metrics>" + body + "</Metrics>" + next + "</ListMetricsResult></ListMetricsResponse>"))
		case "GetMetricStatistics":
			v := map[string]string{"StandardStorage": "100", "GlacierStorage": "20", "StandardIAStorage": "3", "AllStorageTypes": "7"}[f.Get("Dimensions.member.2.Value")]
			w.Write([]byte("<GetMetricStatisticsResponse><GetMetricStatisticsResult><Datapoints><member><Timestamp>" + time.Now().UTC().Add(-24*time.Hour).Format("2006-01-02T15:04:05Z") + "</Timestamp><Average>" + v + "</Average></member></Datapoints></GetMetricStatisticsResult></GetMetricStatisticsResponse>"))
		default:
			t.Errorf("asked %s", f.Get("Action"))
		}
	}))
	t.Cleanup(srv.Close)
	was := awsURL
	awsURL = func(host, pq string) string { return srv.URL + pq }
	t.Cleanup(func() { awsURL = was })
	out := awsList(context.Background(), awsKey{"id", "secret"}, "s3", []string{"us-east-1", "eu-west-1", "ap-northeast-1"}, 0, time.Now())
	b, _ := json.Marshal(out)
	var got struct {
		Rest  any
		Lists map[string]struct{ Items []map[string]any }
	}
	json.Unmarshal(b, &got)
	said := []string{}
	for _, i := range got.Lists["bkt"].Items {
		said = append(said, fmt.Sprint(i["region"], " ", i["name"], " ", i["bytes"], " ", i["count"], " ", len(i)))
	}
	if want := "us-east-1 big 123 7 6|us-east-1 logs 100 7 6|eu-west-1 eu 100 7 6"; strings.Join(said, "|") != want || got.Rest != nil {
		t.Errorf("%s\nwant %s\n%s", strings.Join(said, "|"), want, b)
	}
}

// An instance's last 24 hours are asked with GetMetricStatistics alone,
// which CloudWatch answers a million of a month free of charge.
func TestEC2ReadingsAskNothingChargedFor(t *testing.T) {
	now := time.Date(2026, 12, 14, 9, 30, 0, 0, time.UTC)
	var mu sync.Mutex
	asked := map[string]int{}
	deny := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f := r.PostForm
		name := f.Get("MetricName")
		mu.Lock()
		asked[f.Get("Action")+" "+name]++
		no := deny == name
		mu.Unlock()
		if no {
			w.WriteHeader(403)
			w.Write([]byte(`<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>`))
			return
		}
		if f.Get("StartTime") != "2026-12-13T10:00:00Z" || f.Get("EndTime") != "2026-12-14T09:30:00Z" || f.Get("Period") != "3600" {
			t.Errorf("asked for %s to %s by %s", f.Get("StartTime"), f.Get("EndTime"), f.Get("Period"))
		}
		points := ""
		if name != "mem_used_percent" {
			v := map[string]string{"CPUUtilization": "<Average>12.34</Average><Maximum>56.78</Maximum>"}[name]
			if v == "" {
				v = "<Sum>100</Sum>"
			}
			points = "<member><Timestamp>2026-12-14T09:00:00Z</Timestamp>" + v + "</member><member><Timestamp>2026-12-13T10:00:00Z</Timestamp>" + v + "</member><member><Timestamp>2026-12-12T10:00:00Z</Timestamp>" + v + "</member>"
		}
		w.Write([]byte("<GetMetricStatisticsResponse><GetMetricStatisticsResult><Datapoints>" + points + "</Datapoints></GetMetricStatisticsResult></GetMetricStatisticsResponse>"))
	}))
	t.Cleanup(srv.Close)
	was := awsURL
	awsURL = func(host, pq string) string { return srv.URL + pq }
	t.Cleanup(func() { awsURL = was })
	read := func() (map[string]any, string) {
		return ec2Readings(awsAt(context.Background(), awsKey{"id", "secret"}, "us-east-1", now, time.Second), "i-1", []string{"vol-1", "vol-2"})
	}
	row := func(v any) string {
		o := make([]any, 24)
		o[0], o[23] = v, v
		return fmt.Sprint(o)
	}
	got, why := read()
	want := map[string]any{"cpu": 12.3, "cpu_max": 56.8, "net_in": 100.0, "net_out": 100.0, "disk_r": 300.0, "disk_w": 300.0}
	for k, v := range want {
		if fmt.Sprint(got[k]) != row(v) {
			t.Errorf("%s: %v, want %s", k, got[k], row(v))
		}
	}
	if _, has := got["mem"]; has || why != "" || len(got) != len(want)+2 {
		t.Errorf("read %v (%q)", got, why)
	}
	for k, n := range asked {
		if !strings.HasPrefix(k, "GetMetricStatistics ") || (n != 1 && !(strings.Contains(k, " Volume") && n == 2)) {
			t.Errorf("asked %s %d times", k, n)
		}
	}
	// one it may not read is left out, with what it was to be added to
	deny = "VolumeReadBytes"
	got, why = read()
	if _, has := got["disk_r"]; has || got["disk_w"] == nil || got["cpu"] == nil || why != "no-access" {
		t.Errorf("one refused: %v (%q)", got, why)
	}
}

// More than one answer has room for: what is asked next is of the regions
// that are left, and it comes to an end; a region whose buckets were not all
// read says no size of them.
func TestAWSBucketsOverSeveralAnswers(t *testing.T) {
	passkeyHome(t)
	var mu sync.Mutex
	cut := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f, here := r.PostForm, regexp.MustCompile(`/([a-z0-9-]+)/monitoring/`).FindStringSubmatch(r.Header.Get("Authorization"))[1]
		mu.Lock()
		defer mu.Unlock()
		if f.Get("Action") == "ListMetrics" {
			if f.Get("NextToken") != "" {
				w.WriteHeader(500)
				return
			}
			b := ""
			for c := 0; c < 11; c++ {
				b += fmt.Sprintf(`<member><Dimensions><member><Name>BucketName</Name><Value>b-%s</Value></member><member><Name>StorageType</Name><Value>C%d</Value></member></Dimensions></member>`, here, c)
			}
			next := ""
			if here == cut {
				next = "<NextToken>more</NextToken>"
			}
			w.Write([]byte("<ListMetricsResponse><ListMetricsResult><Metrics>" + b + "</Metrics>" + next + "</ListMetricsResult></ListMetricsResponse>"))
			return
		}
		w.Write([]byte("<GetMetricStatisticsResponse><GetMetricStatisticsResult><Datapoints><member><Timestamp>" + time.Now().UTC().Add(-24*time.Hour).Format("2006-01-02T15:04:05Z") + "</Timestamp><Average>2</Average></member></Datapoints></GetMetricStatisticsResult></GetMetricStatisticsResponse>"))
	}))
	t.Cleanup(srv.Close)
	was := awsURL
	awsURL = func(host, pq string) string { return srv.URL + pq }
	t.Cleanup(func() { awsURL = was })
	ask := func(regions []string, from int) (map[string]string, []string, int, bool) {
		b, _ := json.Marshal(awsList(context.Background(), awsKey{"id", "secret"}, "s3", regions, from, time.Now()))
		var got struct {
			Rest *struct {
				Regions []string
				From    int
			}
			Lists map[string]struct{ Items []map[string]any }
		}
		json.Unmarshal(b, &got)
		size := map[string]string{}
		for _, i := range got.Lists["bkt"].Items {
			size[jStr(i["region"])] = fmt.Sprint(i["bytes"], " ", i["count"])
		}
		if got.Rest == nil {
			return size, nil, 0, true
		}
		return size, got.Rest.Regions, got.Rest.From, false
	}
	regions, from, size, n := append([]string{}, awsEC2Regions[:min(34, len(awsEC2Regions))]...), 0, map[string]string{}, 0
	all := len(regions)
	for done := false; !done; n++ {
		if n > 60 {
			t.Fatalf("no end to it: %v from %d", regions, from)
		}
		s, next, at, end := ask(regions, from)
		for g, v := range s {
			if !strings.Contains(v, "<nil>") || size[g] == "" {
				size[g] = v
			} else if o := strings.Fields(size[g]); o[0] == "<nil>" || o[1] == "<nil>" {
				v := strings.Fields(v)
				for k := range o {
					if v[k] != "<nil>" {
						o[k] = v[k]
					}
				}
				size[g] = strings.Join(o, " ")
			}
		}
		if !end && len(next) == len(regions) && at <= from {
			t.Fatalf("asked the same again: %v from %d", next, at)
		}
		regions, from, done = next, at, end
	}
	if len(size) != all {
		t.Errorf("%d regions of %d", len(size), all)
	}
	for g, v := range size {
		if v != "22 2" {
			t.Errorf("%s: %s", g, v)
		}
	}
	mu.Lock()
	cut = "us-east-1"
	mu.Unlock()
	if s, _, _, _ := ask([]string{"us-east-1", "eu-west-1"}, 0); s["us-east-1"] != "<nil> 2" || s["eu-west-1"] != "22 2" {
		t.Errorf("a list cut short: %v", s)
	}
}
