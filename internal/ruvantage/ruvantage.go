// Package ruvantage asks probes inside Russia whether a server's IP:port accepts a TCP
// connection. The validators run in US data centers and cannot see Russian IP-level blocking
// (TSPU drops packets to blocked addresses); a server that every RU probe fails to reach is
// almost certainly blocked for our users.
//
// It is a TCP-reachability check only: it is blind to TLS/REALITY DPI and to mobile SNI/IP
// whitelists, so a pass proves little. Callers use it as a negative signal only.
//
// Only the server IP and port are sent to the probe services (Globalping, optionally
// check-host.net) — never the config, UUID, SNI or anything about users.
package ruvantage

import (
	"context"
	"encoding/json"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// Target is one server endpoint.
type Target struct {
	IP   string
	Port int
}

// Key is "ip:port" ("[v6]:port" for IPv6), the cache key.
func (t Target) Key() string {
	return netip.AddrPortFrom(netip.MustParseAddr(t.IP), uint16(t.Port)).String()
}

// Valid reports whether t is a public-looking IP literal and a usable port.
func (t Target) Valid() bool {
	a, err := netip.ParseAddr(t.IP)
	if err != nil || t.Port <= 0 || t.Port > 65535 {
		return false
	}
	return a.IsGlobalUnicast() && !a.IsPrivate()
}

// Verdict is the summary of one check.
type Verdict string

const (
	Unknown Verdict = ""        // not checked, or no probe gave a usable answer
	OK      Verdict = "ok"      // every RU probe connected
	Partial Verdict = "partial" // some RU probes connected, some did not (per-ISP blocking?)
	Blocked Verdict = "blocked" // no RU probe could connect
)

// Result is what the cache keeps per IP:port.
type Result struct {
	Checked time.Time `json:"checked"`
	OK      int       `json:"ok"`   // probes that completed a TCP handshake
	Fail    int       `json:"fail"` // probes that finished without one (timeout / refused)
	Via     string    `json:"via"`  // "globalping" | "check-host"
}

// Verdict derives the verdict from the probe counts.
func (r Result) Verdict() Verdict {
	switch {
	case r.OK == 0 && r.Fail == 0:
		return Unknown
	case r.Fail == 0:
		return OK
	case r.OK == 0:
		return Blocked
	default:
		return Partial
	}
}

// Checker runs RU-side TCP checks. Results contains only targets that got a usable answer
// (at least one probe finished); the rest stay unknown and are retried next run.
type Checker interface {
	Name() string
	Check(ctx context.Context, targets []Target) (map[string]Result, RunStats)
}

// RunStats describes one Check call.
type RunStats struct {
	Requested   int    `json:"requested"`
	Checked     int    `json:"checked"` // got a usable answer
	Errors      int    `json:"errors"`
	RateLimited bool   `json:"rate_limited,omitempty"`
	Note        string `json:"note,omitempty"`
}

// Cache maps Target.Key to the last usable result.
type Cache map[string]Result

// DefaultTTL is how long a result is trusted before the endpoint is checked again.
const DefaultTTL = 24 * time.Hour

// Load reads a cache file; a missing or broken file yields an empty cache.
func Load(path string) Cache {
	c := Cache{}
	if b, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(b, &c)
	}
	if c == nil {
		c = Cache{}
	}
	return c
}

// Save writes the cache (sorted keys, compact).
func (c Cache) Save(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// Fresh returns the cached result for key if it is younger than ttl.
func (c Cache) Fresh(key string, ttl time.Duration, now time.Time) (Result, bool) {
	r, ok := c[key]
	if !ok || now.Sub(r.Checked) >= ttl {
		return Result{}, false
	}
	return r, true
}

// Expire drops entries older than ttl.
func (c Cache) Expire(ttl time.Duration, now time.Time) {
	for k, r := range c {
		if now.Sub(r.Checked) >= ttl {
			delete(c, k)
		}
	}
}

// Merge stores results.
func (c Cache) Merge(res map[string]Result) {
	for k, r := range res {
		c[k] = r
	}
}

// Due returns, in order, up to max targets (deduplicated) that have no fresh cache entry.
func (c Cache) Due(targets []Target, max int, ttl time.Duration, now time.Time) []Target {
	seen := map[string]bool{}
	var out []Target
	for _, t := range targets {
		if max > 0 && len(out) >= max {
			break
		}
		if !t.Valid() {
			continue
		}
		k := t.Key()
		if seen[k] {
			continue
		}
		seen[k] = true
		if _, ok := c.Fresh(k, ttl, now); ok {
			continue
		}
		out = append(out, t)
	}
	return out
}

// Counts tallies verdicts of the given keys against the cache (fresh entries only).
func (c Cache) Counts(keys []string, ttl time.Duration, now time.Time) map[Verdict]int {
	out := map[Verdict]int{}
	for _, k := range keys {
		r, ok := c.Fresh(k, ttl, now)
		if !ok {
			out[Unknown]++
			continue
		}
		out[r.Verdict()]++
	}
	return out
}

func atoi(s string) (int, bool) {
	n, err := strconv.Atoi(s)
	return n, err == nil
}
