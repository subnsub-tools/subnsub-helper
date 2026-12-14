package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// awsBillBench is an AWS of one account for the bill: cost answers Cost
// Explorer's nth request (from 1), and asked counts them.
func awsBillBench(t *testing.T, cost func(n int64, body string, w http.ResponseWriter)) (id string, asked *atomic.Int64, at func(time.Time)) {
	t.Helper()
	passkeyHome(t)
	id = awsBillKey(t, "ABCDEFGHIJKLMNOP")
	asked = &atomic.Int64{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "Action=GetCallerIdentity") {
			w.Write([]byte(`<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`))
			return
		}
		if r.Header.Get("X-Amz-Target") != "AWSInsightsIndexService.GetCostAndUsage" {
			t.Errorf("asked %q", r.Header.Get("X-Amz-Target"))
			w.WriteHeader(400)
			return
		}
		cost(asked.Add(1), string(b), w)
	}))
	t.Cleanup(srv.Close)
	wasURL, wasNow, wasWait := awsURL, awsNow, awsWait
	var clock atomic.Int64
	awsURL = func(host, pq string) string { return srv.URL + pq }
	awsNow = func() time.Time { return time.Unix(clock.Load(), 0) }
	awsWait = time.Millisecond
	t.Cleanup(func() { awsURL, awsNow, awsWait = wasURL, wasNow, wasWait })
	at = func(d time.Time) { clock.Store(d.Unix()) }
	at(time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC))
	return id, asked, at
}

func awsBillKey(t *testing.T, end string) string {
	t.Helper()
	out := runCloudKey(cloudKeyLine(t, map[string]any{"op": "add", "p": "aws", "name": "home",
		"f": map[string]string{"keyId": akia + end, "secret": "abcdefghijABCDEFGHIJabcdefghijABCDEFGHIJ"}})).(map[string]any)
	id, _ := out["id"].(string)
	if id == "" {
		t.Fatalf("not kept: %v", out)
	}
	return id
}

func awsBillAsk(ctx context.Context, id string, not ...string) string {
	b, _ := json.Marshal(cloudAnswer(ctx, cloudQuery{P: "aws", Op: "bill", Acct: id, Not: not}, time.Now()))
	return string(b)
}

const awsCostOne = `{"ResultsByTime":[{"TimePeriod":{"Start":"2026-12-02","End":"2026-12-03"},"Groups":[{"Keys":["Amazon Simple Storage Service"],"Metrics":{"UnblendedCost":{"Amount":"1.25","Unit":"USD"}}}]}]%s}`

// An account's bill is asked of AWS once in 12 hours, whoever asks and with
// whichever of its keys, and again once the month has turned.
func TestAWSBillIsReadOnceForEveryBrowser(t *testing.T) {
	id, asked, at := awsBillBench(t, func(n int64, _ string, w http.ResponseWriter) { fmt.Fprintf(w, awsCostOne, "") })
	ctx := context.Background()
	first := awsBillAsk(ctx, id)
	if !strings.Contains(first, `"amount":1.25`) || !strings.Contains(first, `"captured_at":1797238800`) {
		t.Fatalf("the bill: %s", first)
	}
	at(time.Date(2026, 12, 14, 20, 59, 0, 0, time.UTC))
	if again := awsBillAsk(ctx, id); again != first || asked.Load() != 1 {
		t.Fatalf("another browser within 12 hours: %d requests, %s\nwant %s", asked.Load(), again, first)
	}
	other := awsBillKey(t, "QRSTUVWXYZABCDEF")
	if again := awsBillAsk(ctx, other); again != first || asked.Load() != 1 {
		t.Fatalf("another key of the account: %d requests, %s", asked.Load(), again)
	}
	var said struct{ Owner string }
	json.Unmarshal([]byte(first), &said)
	if same := awsBillAsk(ctx, other, said.Owner); !strings.Contains(same, `"same":true`) || strings.Contains(same, `"bill"`) || asked.Load() != 1 {
		t.Fatalf("an account the card has: %s", same)
	}
	// Windows has no such bits; its file takes the folder's access list
	if st, err := os.Stat(awsBillsPath()); err != nil || (runtime.GOOS != "windows" && st.Mode().Perm() != 0o600) {
		t.Fatalf("the file: %v %v", st, err)
	}
	if b, _ := os.ReadFile(awsBillsPath()); strings.Contains(string(b), akia) || strings.Contains(string(b), "123456789012") {
		t.Fatalf("the file names the key or the account: %s", b)
	}
	at(time.Date(2026, 12, 14, 21, 1, 0, 0, time.UTC))
	if next := awsBillAsk(ctx, id); asked.Load() != 2 || next == first {
		t.Fatalf("after 12 hours: %d requests", asked.Load())
	}
	at(time.Date(2026, 12, 31, 23, 0, 0, 0, time.UTC))
	awsBillAsk(ctx, id)
	at(time.Date(2027, 1, 1, 1, 0, 0, 0, time.UTC))
	if awsBillAsk(ctx, id); asked.Load() != 4 {
		t.Fatalf("the month has turned: %d requests, want 4", asked.Load())
	}
	// what was read with a key goes with it
	runCloudKey(cloudKeyLine(t, map[string]any{"op": "rm", "p": "aws", "id": id}))
	if _, err := os.Stat(awsBillsPath()); !os.IsNotExist(err) {
		t.Fatalf("the bill outlived its key: %v", err)
	}
}

// Asked by several at once, and by one that has gone before it is answered:
// one reading, and it is kept.
func TestAWSBillAskedAtOnceIsOneReading(t *testing.T) {
	gone, cancel := context.WithCancel(context.Background())
	id, asked, _ := awsBillBench(t, func(n int64, _ string, w http.ResponseWriter) {
		cancel()
		time.Sleep(50 * time.Millisecond)
		fmt.Fprintf(w, awsCostOne, "")
	})
	awsBillAsk(gone, id)
	if asked.Load() != 1 {
		t.Fatalf("%d requests", asked.Load())
	}
	var wg sync.WaitGroup
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if s := awsBillAsk(context.Background(), id); !strings.Contains(s, `"amount":1.25`) {
				t.Errorf("answered %s", s)
			}
		}()
	}
	wg.Wait()
	if asked.Load() != 1 {
		t.Fatalf("%d requests for one bill", asked.Load())
	}
	// a start later: what the file has
	awsBills.path = ""
	if awsBillAsk(context.Background(), id); asked.Load() != 1 {
		t.Fatalf("started again: %d requests", asked.Load()-1)
	}
	// nothing kept, and nowhere to write it
	os.Remove(awsBillsPath())
	awsBills.path = ""
	os.MkdirAll(awsBillsPath()+"/x", 0o700)
	for i := 0; i < 3; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); awsBillAsk(context.Background(), id) }()
	}
	wg.Wait()
	if asked.Load() != 2 {
		t.Fatalf("asked three times at once, the file not to be written: %d requests, want 1", asked.Load()-1)
	}
}

// A key removed while its bill is being read: what comes is not kept.
func TestAWSBillOfAKeyRemovedMeanwhile(t *testing.T) {
	var id string
	id, asked, _ := awsBillBench(t, func(n int64, _ string, w http.ResponseWriter) {
		runCloudKey(cloudKeyLine(t, map[string]any{"op": "rm", "p": "aws", "id": id}))
		fmt.Fprintf(w, awsCostOne, "")
	})
	awsBillAsk(context.Background(), id)
	if _, err := os.Stat(awsBillsPath()); asked.Load() != 1 || !os.IsNotExist(err) || len(awsBills.list) != 0 {
		t.Fatalf("kept after its key went: %d asked, %v, %v", asked.Load(), err, awsBills.list)
	}
}

// A reading that failed is tried again at once if AWS charged nothing for
// it, and as long after as a bill is if it did, whatever came of the answer.
func TestAWSBillThatFailed(t *testing.T) {
	var refuse atomic.Bool
	refuse.Store(true)
	id, asked, at := awsBillBench(t, func(n int64, body string, w http.ResponseWriter) {
		switch {
		case refuse.Load():
			w.WriteHeader(400)
			w.Write([]byte(`{"__type":"AccessDeniedException"}`))
		case strings.Contains(body, "NextPageToken"):
			w.WriteHeader(500)
		default:
			fmt.Fprintf(w, awsCostOne, `,"NextPageToken":"more"`)
		}
	})
	ctx := context.Background()
	for i := int64(1); i <= 2; i++ {
		if s := awsBillAsk(ctx, id); !strings.Contains(s, `"bill_error":"no-access"`) || asked.Load() != i {
			t.Fatalf("refused, time %d: %d requests, %s", i, asked.Load(), s)
		}
	}
	refuse.Store(false)
	s := awsBillAsk(ctx, id)
	n := asked.Load()
	if !strings.Contains(s, `"bill_error":"refused"`) || n != 4 {
		t.Fatalf("cut short: %d requests, %s", n, s)
	}
	at(time.Date(2026, 12, 14, 20, 59, 0, 0, time.UTC))
	if again := awsBillAsk(ctx, id); again != s || asked.Load() != n {
		t.Fatalf("within 12 hours: %d more requests, %s", asked.Load()-n, again)
	}
	at(time.Date(2026, 12, 14, 21, 1, 0, 0, time.UTC))
	if awsBillAsk(ctx, id); asked.Load() == n {
		t.Fatal("after 12 hours it was not tried again")
	}
}

// What AWS took and answered is charged for though the answer cannot be read.
func TestAWSBillAnsweredWithWhatCannotBeRead(t *testing.T) {
	for _, body := range []string{"<html>", `{"ResultsByTime":[`} {
		id, asked, _ := awsBillBench(t, func(n int64, _ string, w http.ResponseWriter) { w.Write([]byte(body)) })
		for i := 0; i < 2; i++ {
			if s := awsBillAsk(context.Background(), id); !strings.Contains(s, `"bill_error":"refused"`) || asked.Load() != 1 {
				t.Fatalf("%q, time %d: %d requests, %s", body, i+1, asked.Load(), s)
			}
		}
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
