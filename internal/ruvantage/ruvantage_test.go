package ruvantage

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestVerdict(t *testing.T) {
	for _, c := range []struct {
		ok, fail int
		want     Verdict
	}{{0, 0, Unknown}, {2, 0, OK}, {0, 2, Blocked}, {1, 1, Partial}} {
		if got := (Result{OK: c.ok, Fail: c.fail}).Verdict(); got != c.want {
			t.Errorf("ok=%d fail=%d: %q want %q", c.ok, c.fail, got, c.want)
		}
	}
}

func TestTarget(t *testing.T) {
	if k := (Target{IP: "2001:db8::1", Port: 443}).Key(); k != "[2001:db8::1]:443" {
		t.Error(k)
	}
	for tg, want := range map[Target]bool{
		{"1.1.1.1", 443}: true, {"10.0.0.1", 443}: false, {"127.0.0.1", 443}: false,
		{"example.com", 443}: false, {"1.1.1.1", 0}: false, {"2606:4700::1111", 8443}: true,
	} {
		if tg.Valid() != want {
			t.Errorf("%v valid=%v", tg, !want)
		}
	}
}

func TestCache(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	c := Cache{
		"1.1.1.1:443": {Checked: now.Add(-time.Hour), OK: 2},
		"2.2.2.2:443": {Checked: now.Add(-25 * time.Hour), Fail: 2},
	}
	ts := []Target{{"1.1.1.1", 443}, {"2.2.2.2", 443}, {"10.0.0.1", 443}, {"3.3.3.3", 443}, {"3.3.3.3", 443}, {"4.4.4.4", 443}}
	due := c.Due(ts, 2, DefaultTTL, now)
	if len(due) != 2 || due[0].IP != "2.2.2.2" || due[1].IP != "3.3.3.3" {
		t.Fatalf("due=%v (stale first, cached/private/dupes skipped, capped at 2)", due)
	}
	counts := c.Counts([]string{"1.1.1.1:443", "2.2.2.2:443", "9.9.9.9:1"}, DefaultTTL, now)
	if counts[OK] != 1 || counts[Unknown] != 2 {
		t.Errorf("counts=%v", counts)
	}
	c.Expire(DefaultTTL, now)
	if len(c) != 1 {
		t.Fatalf("expire left %v", c)
	}
	p := filepath.Join(t.TempDir(), "state", "ruvantage.json")
	if err := c.Save(p); err != nil {
		t.Fatal(err)
	}
	if got := Load(p); len(got) != 1 || got["1.1.1.1:443"].OK != 2 {
		t.Fatalf("roundtrip: %v", got)
	}
	if got := Load(filepath.Join(t.TempDir(), "missing.json")); got == nil || len(got) != 0 {
		t.Fatal("missing file must give an empty cache")
	}
}

// fakeGP imitates the Globalping API: port 443 connects from every probe, port 81 from none,
// port 82 from one of two; port 99 makes the probe "failed" (no answer about the target).
type fakeGP struct {
	t         *testing.T
	mu        sync.Mutex
	remaining int
	creates   int32
	gets      map[string]int
	status429 bool // every create answers 429
	noEyeball bool // creates with the eyeball-network tag answer 422
	lastBody  gpRequest
	auth      string
}

func (f *fakeGP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/v1/measurements":
		atomic.AddInt32(&f.creates, 1)
		f.auth = r.Header.Get("Authorization")
		var req gpRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			f.t.Errorf("bad body: %v", err)
		}
		f.lastBody = req
		if f.status429 {
			w.Header().Set("X-RateLimit-Remaining", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			fmt.Fprint(w, `{"error":{"type":"too_many_requests","message":"x"}}`)
			return
		}
		if f.noEyeball && len(req.Locations) > 0 && len(req.Locations[0].Tags) > 0 {
			w.WriteHeader(http.StatusUnprocessableEntity)
			fmt.Fprint(w, `{"error":{"type":"no_probes_found","message":"No matching IPv4 probes available."}}`)
			return
		}
		f.remaining -= req.Locations[0].Limit
		w.Header().Set("X-RateLimit-Remaining", fmt.Sprint(f.remaining))
		w.Header().Set("X-Request-Cost", fmt.Sprint(req.Locations[0].Limit))
		w.Header().Set("Location", "/v1/measurements/x")
		w.WriteHeader(http.StatusAccepted)
		fmt.Fprintf(w, `{"id":"%s_%d","probesCount":%d}`, req.Target, req.MeasurementOptions.Port, req.Locations[0].Limit)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/measurements/"):
		id := strings.TrimPrefix(r.URL.Path, "/v1/measurements/")
		f.gets[id]++
		if f.gets[id] == 1 {
			fmt.Fprintf(w, `{"id":"%s","type":"ping","status":"in-progress","results":[]}`, id)
			return
		}
		var port int
		fmt.Sscanf(id[strings.LastIndex(id, "_")+1:], "%d", &port)
		res := func(rcv int) string {
			return fmt.Sprintf(`{"probe":{"country":"RU","network":"X","tags":["eyeball-network"]},"result":{"status":"finished","rawOutput":"..","resolvedAddress":"1.2.3.4","timings":[],"stats":{"min":null,"max":null,"avg":null,"total":2,"loss":0,"rcv":%d,"drop":0}}}`, rcv)
		}
		failed := `{"probe":{"country":"RU"},"result":{"status":"failed","rawOutput":"internal error"}}`
		var rs []string
		switch port {
		case 443:
			rs = []string{res(2), res(1)}
		case 81:
			rs = []string{res(0), res(0)}
		case 82:
			rs = []string{res(2), res(0)}
		case 99:
			rs = []string{failed, failed}
		}
		fmt.Fprintf(w, `{"id":"%s","type":"ping","status":"finished","results":[%s]}`, id, strings.Join(rs, ","))
	default:
		http.NotFound(w, r)
	}
}

func newGP(t *testing.T, f *fakeGP) (*Globalping, func()) {
	f.t = t
	f.gets = map[string]int{}
	srv := httptest.NewServer(f)
	return &Globalping{BaseURL: srv.URL, Poll: 5 * time.Millisecond, MaxWait: 2 * time.Second, Concurrency: 2}, srv.Close
}

func TestGlobalpingVerdicts(t *testing.T) {
	f := &fakeGP{remaining: 250}
	g, stop := newGP(t, f)
	defer stop()
	g.Token = "tok"
	ts := []Target{{"1.1.1.1", 443}, {"1.1.1.1", 81}, {"1.1.1.1", 82}, {"1.1.1.1", 99}}
	res, rs := g.Check(context.Background(), ts)
	want := map[string]Verdict{"1.1.1.1:443": OK, "1.1.1.1:81": Blocked, "1.1.1.1:82": Partial}
	if len(res) != len(want) {
		t.Fatalf("results %v", res)
	}
	for k, v := range want {
		if res[k].Verdict() != v || res[k].Via != "globalping" || res[k].Checked.IsZero() {
			t.Errorf("%s: %+v want %s", k, res[k], v)
		}
	}
	if rs.Requested != 4 || rs.Checked != 3 || rs.RateLimited {
		t.Errorf("stats %+v", rs)
	}
	b := f.lastBody
	if b.Type != "ping" || b.MeasurementOptions.Protocol != "TCP" || b.Locations[0].Country != "RU" ||
		b.Locations[0].Tags[0] != "eyeball-network" || b.Locations[0].Limit != 2 || b.Timeout != 10 {
		t.Errorf("request body %+v", b)
	}
	if f.auth != "Bearer tok" {
		t.Errorf("auth header %q", f.auth)
	}
}

func TestGlobalpingRespectsRemaining(t *testing.T) {
	f := &fakeGP{remaining: 5} // room for 2 measurements of 2 probes, then remaining=1 < 2
	g, stop := newGP(t, f)
	defer stop()
	g.Concurrency = 1
	var ts []Target
	for i := 1; i <= 10; i++ {
		ts = append(ts, Target{fmt.Sprintf("1.1.1.%d", i), 443})
	}
	res, _ := g.Check(context.Background(), ts)
	if f.creates != 2 || len(res) != 2 {
		t.Fatalf("creates=%d results=%d, want 2/2", f.creates, len(res))
	}
}

func TestGlobalping429StopsRun(t *testing.T) {
	f := &fakeGP{remaining: 250, status429: true}
	g, stop := newGP(t, f)
	defer stop()
	g.Concurrency = 1
	res, rs := g.Check(context.Background(), []Target{{"1.1.1.1", 443}, {"1.1.1.2", 443}, {"1.1.1.3", 443}})
	if len(res) != 0 || !rs.RateLimited || f.creates != 1 {
		t.Fatalf("res=%v stats=%+v creates=%d", res, rs, f.creates)
	}
}

func TestGlobalpingFallsBackToAnyRUProbe(t *testing.T) {
	f := &fakeGP{remaining: 250, noEyeball: true}
	g, stop := newGP(t, f)
	defer stop()
	g.Concurrency = 1
	res, _ := g.Check(context.Background(), []Target{{"1.1.1.1", 81}, {"1.1.1.2", 443}})
	if len(res) != 2 || f.creates != 3 { // 422 + retry, then straight to the tag-less request
		t.Fatalf("res=%v creates=%d", res, f.creates)
	}
}

func TestGlobalpingDeadlineNeverHangs(t *testing.T) {
	hang := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-hang:
		}
	}))
	defer srv.Close()
	defer close(hang)
	g := &Globalping{BaseURL: srv.URL, Poll: 5 * time.Millisecond}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	res, rs := g.Check(ctx, []Target{{"1.1.1.1", 443}, {"1.1.1.2", 443}})
	if len(res) != 0 || time.Since(start) > 3*time.Second || rs.Note == "" {
		t.Fatalf("res=%v stats=%+v took %v", res, rs, time.Since(start))
	}
}

// fakeCH imitates check-host.net.
func newCH(t *testing.T) (*CheckHost, *int32, func()) {
	var checks int32
	pending := map[string]bool{}
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "application/json" {
			t.Errorf("missing Accept header")
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/nodes/hosts":
			fmt.Fprint(w, `{"nodes":{"ru1.node.check-host.net":{"asn":"AS1","ip":"x","location":["ru","Russia","Moscow"]},
				"de1.node.check-host.net":{"location":["de","Germany","Frankfurt"]},
				"ru3.node.check-host.net":{"location":["ru","Russia","Saint Petersburg"]}}}`)
		case r.URL.Path == "/check-tcp":
			atomic.AddInt32(&checks, 1)
			nodes := r.URL.Query()["node"]
			if strings.Join(nodes, ",") != "ru1.node.check-host.net,ru3.node.check-host.net" {
				t.Errorf("nodes %v", nodes)
			}
			id := strings.NewReplacer(":", "_", ".", "-").Replace(r.URL.Query().Get("host"))
			pending[id] = true
			fmt.Fprintf(w, `{"nodes":{},"ok":1,"permanent_link":"x","request_id":"%s"}`, id)
		case strings.HasPrefix(r.URL.Path, "/check-result/"):
			id := strings.TrimPrefix(r.URL.Path, "/check-result/")
			if pending[id] {
				pending[id] = false
				fmt.Fprint(w, `{"ru1.node.check-host.net":null,"ru3.node.check-host.net":null}`)
				return
			}
			switch {
			case strings.HasSuffix(id, "_443"):
				fmt.Fprint(w, `{"ru1.node.check-host.net":[{"address":"1.1.1.1","time":0.002}],"ru3.node.check-host.net":[{"address":"1.1.1.1","time":0.01}]}`)
			default:
				fmt.Fprint(w, `{"ru1.node.check-host.net":[{"error":"Connection timed out"}],"ru3.node.check-host.net":[{"error":"Connection timed out"}]}`)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	return &CheckHost{BaseURL: srv.URL, Gap: -1, Poll: 5 * time.Millisecond, MaxWait: 2 * time.Second, MaxTargets: 2}, &checks, srv.Close
}

func TestCheckHost(t *testing.T) {
	c, checks, stop := newCH(t)
	defer stop()
	res, rs := c.Check(context.Background(), []Target{{"1.1.1.1", 443}, {"1.1.1.1", 81}, {"1.1.1.2", 443}})
	if *checks != 2 || rs.Checked != 2 { // MaxTargets caps the run
		t.Fatalf("checks=%d stats=%+v", *checks, rs)
	}
	if res["1.1.1.1:443"].Verdict() != OK || res["1.1.1.1:81"].Verdict() != Blocked || res["1.1.1.1:81"].Via != "check-host" {
		t.Fatalf("res=%v", res)
	}
}

func TestChainFallsBackOnRateLimit(t *testing.T) {
	f := &fakeGP{remaining: 250, status429: true}
	g, stop := newGP(t, f)
	defer stop()
	c, checks, stop2 := newCH(t)
	defer stop2()
	ch := Chain{Primary: g, Fallback: c}
	if ch.Name() != "globalping+check-host" {
		t.Error(ch.Name())
	}
	res, rs := ch.Check(context.Background(), []Target{{"1.1.1.1", 443}, {"1.1.1.1", 81}})
	if len(res) != 2 || *checks != 2 || rs.Checked != 2 || !rs.RateLimited {
		t.Fatalf("res=%v stats=%+v", res, rs)
	}
	// a healthy primary never touches the fallback
	f2 := &fakeGP{remaining: 250}
	g2, stop3 := newGP(t, f2)
	defer stop3()
	*checks = 0
	if res, _ := (Chain{Primary: g2, Fallback: c}).Check(context.Background(), []Target{{"1.1.1.1", 443}}); len(res) != 1 || *checks != 0 {
		t.Fatalf("fallback used: res=%v checks=%d", res, *checks)
	}
}
