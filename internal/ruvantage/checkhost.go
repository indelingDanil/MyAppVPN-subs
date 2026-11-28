package ruvantage

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

// CheckHost is the optional fallback: check-host.net TCP checks from its Russian nodes
// (only two, both in data centers, at the time of writing). The API has no documented limits,
// so it is used sequentially and for a handful of targets only.
//
//	GET /nodes/hosts                                   → {"nodes":{"ru1.node.check-host.net":{"location":["ru",..]..}}}
//	GET /check-tcp?host=<ip>:<port>&node=ru1..&node=ru3.. → {"ok":1,"request_id":"..","nodes":{..}}
//	GET /check-result/<id>  → {"ru1..":null}                       (pending)
//	                          {"ru1..":[{"address":"..","time":0.02}]} (connected)
//	                          {"ru1..":[{"error":"Connection timed out"}]}
//
// All requests carry Accept: application/json.
type CheckHost struct {
	BaseURL    string        // default https://check-host.net
	MaxTargets int           // hard cap per run (default 20)
	Gap        time.Duration // pause between targets (default 1 s)
	Poll       time.Duration // default 2 s
	MaxWait    time.Duration // per target (default 30 s)
	UserAgent  string
	HTTP       *http.Client
}

func (c *CheckHost) Name() string { return "check-host" }

func (c *CheckHost) defaults() {
	if c.BaseURL == "" {
		c.BaseURL = "https://check-host.net"
	}
	c.BaseURL = strings.TrimRight(c.BaseURL, "/")
	if c.MaxTargets <= 0 {
		c.MaxTargets = 20
	}
	if c.Gap < 0 {
		c.Gap = 0
	} else if c.Gap == 0 {
		c.Gap = time.Second
	}
	if c.Poll <= 0 {
		c.Poll = 2 * time.Second
	}
	if c.MaxWait <= 0 {
		c.MaxWait = 30 * time.Second
	}
	if c.UserAgent == "" {
		c.UserAgent = "MyAppVPN-subs-ruvantage/1"
	}
	if c.HTTP == nil {
		c.HTTP = &http.Client{Timeout: 30 * time.Second}
	}
}

func (c *CheckHost) get(ctx context.Context, path string, v any) error {
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return err
	}
	r.Header.Set("Accept", "application/json")
	r.Header.Set("User-Agent", c.UserAgent)
	resp, err := c.HTTP.Do(r)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("check-host %s: HTTP %d", path, resp.StatusCode)
	}
	return json.Unmarshal(b, v)
}

// ruNodes lists the node names located in RU.
func (c *CheckHost) ruNodes(ctx context.Context) ([]string, error) {
	var nh struct {
		Nodes map[string]struct {
			Location []string `json:"location"`
		} `json:"nodes"`
	}
	if err := c.get(ctx, "/nodes/hosts", &nh); err != nil {
		return nil, err
	}
	var out []string
	for name, n := range nh.Nodes {
		if len(n.Location) > 0 && strings.EqualFold(n.Location[0], "ru") {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (c *CheckHost) Check(ctx context.Context, targets []Target) (map[string]Result, RunStats) {
	c.defaults()
	out := map[string]Result{}
	rs := RunStats{Requested: len(targets)}
	if len(targets) > c.MaxTargets {
		targets = targets[:c.MaxTargets]
	}
	nodes, err := c.ruNodes(ctx)
	if err != nil || len(nodes) == 0 {
		rs.Errors++
		rs.Note = "no RU nodes"
		return out, rs
	}
	q := url.Values{}
	for _, n := range nodes {
		q.Add("node", n)
	}
	for i, t := range targets {
		if ctx.Err() != nil {
			rs.Note = "deadline reached"
			break
		}
		if i > 0 && c.Gap > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(c.Gap):
			}
		}
		r, err := c.one(ctx, t, q)
		if err != nil {
			rs.Errors++
			continue
		}
		if r.Verdict() != Unknown {
			out[t.Key()] = r
		}
	}
	rs.Checked = len(out)
	return out, rs
}

func (c *CheckHost) one(ctx context.Context, t Target, nodes url.Values) (Result, error) {
	q := url.Values{"host": {t.Key()}}
	for _, n := range nodes["node"] {
		q.Add("node", n)
	}
	var cr struct {
		OK        int    `json:"ok"`
		RequestID string `json:"request_id"`
	}
	if err := c.get(ctx, "/check-tcp?"+q.Encode(), &cr); err != nil {
		return Result{}, err
	}
	if cr.OK != 1 || cr.RequestID == "" {
		return Result{}, fmt.Errorf("check-host: not accepted")
	}
	wctx, cancel := context.WithTimeout(ctx, c.MaxWait)
	defer cancel()
	for {
		select {
		case <-wctx.Done():
			return Result{}, wctx.Err()
		case <-time.After(c.Poll):
		}
		var res map[string]json.RawMessage
		if err := c.get(wctx, "/check-result/"+url.PathEscape(cr.RequestID), &res); err != nil {
			continue
		}
		r, done := parseCheckHost(res)
		if done {
			r.Checked, r.Via = time.Now().UTC().Truncate(time.Second), c.Name()
			return r, nil
		}
	}
}

// parseCheckHost tallies a /check-result body; done=false while any node is pending.
func parseCheckHost(res map[string]json.RawMessage) (Result, bool) {
	var r Result
	if len(res) == 0 {
		return r, false
	}
	for _, raw := range res {
		var items []map[string]any
		if err := json.Unmarshal(raw, &items); err != nil || items == nil {
			return r, false // null = still running
		}
		ok := false
		for _, it := range items {
			if _, has := it["error"]; has {
				continue
			}
			if _, has := it["time"]; has {
				ok = true
			}
		}
		if ok {
			r.OK++
		} else if len(items) > 0 {
			r.Fail++
		}
	}
	return r, true
}

// Chain runs Primary, then Fallback (if set) on the targets Primary left unanswered because
// it was rate limited or failed outright.
type Chain struct {
	Primary, Fallback Checker
}

func (c Chain) Name() string {
	if c.Fallback == nil {
		return c.Primary.Name()
	}
	return c.Primary.Name() + "+" + c.Fallback.Name()
}

func (c Chain) Check(ctx context.Context, targets []Target) (map[string]Result, RunStats) {
	out, rs := c.Primary.Check(ctx, targets)
	if c.Fallback == nil || ctx.Err() != nil || (!rs.RateLimited && rs.Errors == 0) {
		return out, rs
	}
	var left []Target
	for _, t := range targets {
		if _, ok := out[t.Key()]; !ok {
			left = append(left, t)
		}
	}
	if len(left) == 0 {
		return out, rs
	}
	fo, frs := c.Fallback.Check(ctx, left)
	for k, r := range fo {
		out[k] = r
	}
	rs.Checked = len(out)
	rs.Errors += frs.Errors
	if frs.Checked > 0 {
		rs.Note = strings.TrimSpace(rs.Note + fmt.Sprintf(" (%s answered %d)", c.Fallback.Name(), frs.Checked))
	}
	return out, rs
}
