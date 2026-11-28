package ruvantage

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Globalping runs TCP pings from Russian probes through the Globalping API
// (https://api.globalping.io, OpenAPI at /v1/spec.yaml). One measurement per target:
//
//	POST /v1/measurements {"type":"ping","target":"<ip>","locations":[{"country":"RU",
//	     "tags":["eyeball-network"],"limit":2}],"measurementOptions":{"protocol":"TCP",
//	     "port":<port>,"packets":2}}  → 202 {"id":..,"probesCount":N}
//	GET  /v1/measurements/<id>       → poll (≥ 500 ms apart) until status != "in-progress"
//
// Each probe in a measurement costs one "test": anonymous clients get 250 tests/hour per IP,
// a free token 500/hour. The X-RateLimit-Remaining header of every create is respected, and
// a 429 stops the run.
type Globalping struct {
	BaseURL     string        // default https://api.globalping.io
	Token       string        // optional Bearer token (GLOBALPING_TOKEN)
	Probes      int           // RU probes per target (default 2)
	Packets     int           // TCP handshakes per probe (default 2)
	ProbeTO     int           // probe-side timeout, seconds (5..30, default 10)
	Concurrency int           // measurements in flight (default 4)
	Poll        time.Duration // poll interval (default 1 s; keep >= 500 ms against the real API)
	MaxWait     time.Duration // per-measurement deadline (default 45 s)
	UserAgent   string
	HTTP        *http.Client
}

func (g *Globalping) Name() string { return "globalping" }

func (g *Globalping) defaults() {
	if g.BaseURL == "" {
		g.BaseURL = "https://api.globalping.io"
	}
	g.BaseURL = strings.TrimRight(g.BaseURL, "/")
	if g.Probes <= 0 {
		g.Probes = 2
	}
	if g.Packets <= 0 {
		g.Packets = 2
	}
	if g.ProbeTO < 5 || g.ProbeTO > 30 {
		g.ProbeTO = 10
	}
	if g.Concurrency <= 0 {
		g.Concurrency = 4
	}
	if g.Poll <= 0 {
		g.Poll = time.Second // the API asks for >= 500 ms between polls of one measurement
	}
	if g.MaxWait <= 0 {
		g.MaxWait = 45 * time.Second
	}
	if g.UserAgent == "" {
		g.UserAgent = "MyAppVPN-subs-ruvantage/1 (+https://github.com/indelingDanil/MyAppVPN-subs)"
	}
	if g.HTTP == nil {
		g.HTTP = &http.Client{Timeout: 30 * time.Second}
	}
}

type gpLocation struct {
	Country string   `json:"country"`
	Tags    []string `json:"tags,omitempty"`
	Limit   int      `json:"limit"`
}

type gpRequest struct {
	Type               string       `json:"type"`
	Target             string       `json:"target"`
	Locations          []gpLocation `json:"locations"`
	Timeout            int          `json:"timeout,omitempty"`
	MeasurementOptions struct {
		Protocol string `json:"protocol"`
		Port     int    `json:"port"`
		Packets  int    `json:"packets"`
	} `json:"measurementOptions"`
}

type gpMeasurement struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Results []struct {
		Probe struct {
			Country string `json:"country"`
		} `json:"probe"`
		Result struct {
			Status string `json:"status"`
			Stats  *struct {
				Total int `json:"total"`
				Rcv   int `json:"rcv"`
			} `json:"stats"`
		} `json:"result"`
	} `json:"results"`
}

// gpState is shared by the workers of one Check.
type gpState struct {
	mu          sync.Mutex
	stop        bool // rate limit hit / budget exhausted
	rateLimited bool
	remaining   int  // last X-RateLimit-Remaining, -1 = unknown
	anyProbe    bool // fall back to any RU probe (no eyeball-network probes available)
	errs        int
	note        string
}

func (g *Globalping) Check(ctx context.Context, targets []Target) (map[string]Result, RunStats) {
	g.defaults()
	st := &gpState{remaining: -1}
	out := map[string]Result{}
	var outMu sync.Mutex
	jobs := make(chan Target)
	var wg sync.WaitGroup
	for w := 0; w < g.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				r, ok := g.one(ctx, st, t)
				if ok {
					outMu.Lock()
					out[t.Key()] = r
					outMu.Unlock()
				}
			}
		}()
	}
feed:
	for _, t := range targets {
		st.mu.Lock()
		stop := st.stop
		st.mu.Unlock()
		if stop || ctx.Err() != nil {
			break
		}
		select {
		case jobs <- t:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	rs := RunStats{Requested: len(targets), Checked: len(out), Errors: st.errs, RateLimited: st.rateLimited, Note: st.note}
	if ctx.Err() != nil && rs.Note == "" {
		rs.Note = "deadline reached"
	}
	return out, rs
}

// one creates and polls a single measurement. ok=false: no usable answer.
func (g *Globalping) one(ctx context.Context, st *gpState, t Target) (Result, bool) {
	st.mu.Lock()
	if st.stop || (st.remaining >= 0 && st.remaining < g.Probes) {
		st.stop = true
		st.mu.Unlock()
		return Result{}, false
	}
	anyProbe := st.anyProbe
	st.mu.Unlock()

	id, code, err := g.create(ctx, st, t, anyProbe)
	if code == http.StatusUnprocessableEntity && !anyProbe {
		// no eyeball-network probe in RU right now: any RU probe is better than none
		st.mu.Lock()
		st.anyProbe = true
		st.mu.Unlock()
		id, code, err = g.create(ctx, st, t, true)
	}
	if err != nil {
		st.mu.Lock()
		st.errs++
		if code == http.StatusTooManyRequests {
			st.stop, st.rateLimited = true, true
			st.note = "rate limit reached"
		} else if code == http.StatusUnprocessableEntity {
			st.stop = true
			st.note = "no RU probes available"
		}
		st.mu.Unlock()
		return Result{}, false
	}
	m, err := g.wait(ctx, id)
	if err != nil {
		st.mu.Lock()
		st.errs++
		st.mu.Unlock()
		return Result{}, false
	}
	r := Result{Checked: time.Now().UTC().Truncate(time.Second), Via: g.Name()}
	for _, it := range m.Results {
		// "failed"/"offline" are probe-side problems, not an answer about the target
		if it.Result.Status != "finished" || it.Result.Stats == nil || it.Result.Stats.Total == 0 {
			continue
		}
		if it.Probe.Country != "" && it.Probe.Country != "RU" {
			continue
		}
		if it.Result.Stats.Rcv > 0 {
			r.OK++
		} else {
			r.Fail++
		}
	}
	return r, r.Verdict() != Unknown
}

func (g *Globalping) create(ctx context.Context, st *gpState, t Target, anyProbe bool) (string, int, error) {
	var req gpRequest
	req.Type, req.Target, req.Timeout = "ping", t.IP, g.ProbeTO
	loc := gpLocation{Country: "RU", Limit: g.Probes}
	if !anyProbe {
		loc.Tags = []string{"eyeball-network"} // residential ISPs: behind the TSPU, like our users
	}
	req.Locations = []gpLocation{loc}
	req.MeasurementOptions.Protocol, req.MeasurementOptions.Port, req.MeasurementOptions.Packets = "TCP", t.Port, g.Packets
	body, _ := json.Marshal(req)
	hr, err := http.NewRequestWithContext(ctx, http.MethodPost, g.BaseURL+"/v1/measurements", bytes.NewReader(body))
	if err != nil {
		return "", 0, err
	}
	hr.Header.Set("Content-Type", "application/json")
	g.headers(hr)
	resp, err := g.HTTP.Do(hr)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if n, ok := atoi(resp.Header.Get("X-RateLimit-Remaining")); ok {
		st.mu.Lock()
		st.remaining = n
		st.mu.Unlock()
	}
	if resp.StatusCode != http.StatusAccepted {
		return "", resp.StatusCode, fmt.Errorf("globalping create: HTTP %d: %.200s", resp.StatusCode, b)
	}
	var cr struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(b, &cr); err != nil || cr.ID == "" {
		return "", resp.StatusCode, fmt.Errorf("globalping create: bad body %.200s", b)
	}
	return cr.ID, resp.StatusCode, nil
}

func (g *Globalping) wait(ctx context.Context, id string) (*gpMeasurement, error) {
	ctx, cancel := context.WithTimeout(ctx, g.MaxWait)
	defer cancel()
	for {
		// first result is never ready instantly; the API asks for ≥ 500 ms between polls
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(g.Poll):
		}
		hr, err := http.NewRequestWithContext(ctx, http.MethodGet, g.BaseURL+"/v1/measurements/"+id, nil)
		if err != nil {
			return nil, err
		}
		g.headers(hr)
		resp, err := g.HTTP.Do(hr)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			continue // poll rate limit: back off one interval
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("globalping get: HTTP %d", resp.StatusCode)
		}
		var m gpMeasurement
		if err := json.Unmarshal(b, &m); err != nil {
			return nil, err
		}
		if m.Status != "in-progress" {
			return &m, nil
		}
	}
}

func (g *Globalping) headers(r *http.Request) {
	r.Header.Set("User-Agent", g.UserAgent)
	r.Header.Set("Accept", "application/json")
	if g.Token != "" {
		r.Header.Set("Authorization", "Bearer "+g.Token)
	}
}
