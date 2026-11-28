package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"time"

	"github.com/indelingDanil/MyAppVPN-subs/internal/geo"
	"github.com/indelingDanil/MyAppVPN-subs/internal/ruvantage"
	"github.com/indelingDanil/MyAppVPN-subs/internal/vless"
)

// RUCachePath keeps RU-vantage results across runs (carried on the output branch).
func RUCachePath(dir string) string { return filepath.Join(StateDir(dir), "ruvantage.json") }

// RUStatsPath is this run's RU-check summary, read by publish for stats.md / meta.json.
func RUStatsPath(dir string) string { return filepath.Join(dir, "ruvantage.json") }

// RUCheckOptions tune the optional RU-vantage stage.
type RUCheckOptions struct {
	Max       int           // check at most this many uncached IP:ports per run (best-ranked first)
	TTL       time.Duration // cached results younger than this are not re-checked
	Budget    time.Duration // wall-clock limit for the whole stage
	Checker   ruvantage.Checker
	Whitelist *Whitelist // optional: rank like publish (CIDR hit, dataset SNI); nil = built-in SNI only
}

// RUCheckStats is written to RUStatsPath.
type RUCheckStats struct {
	Via    string `json:"via"`
	Cached int    `json:"cached"` // fresh cache entries before the run
	Due    int    `json:"due"`    // uncached endpoints sent to the checker
	ruvantage.RunStats
}

// ruTarget is the endpoint RU probes are asked about: the IP the validator connected to, else
// a literal-IP host. Configs with only a hostname are skipped (only IPs leave the pipeline).
func ruTarget(c Candidate) (ruvantage.Target, bool) {
	ip := c.IP
	if ip == "" {
		if _, err := netip.ParseAddr(c.Host); err == nil {
			ip = c.Host
		}
	}
	t := ruvantage.Target{IP: ip, Port: c.Port}
	return t, ip != "" && t.Valid()
}

// ruVerdict looks a candidate up in the cache.
func ruVerdict(cache ruvantage.Cache, c Candidate, ttl time.Duration, now time.Time) ruvantage.Verdict {
	t, ok := ruTarget(c)
	if !ok {
		return ruvantage.Unknown
	}
	r, ok := cache.Fresh(t.Key(), ttl, now)
	if !ok {
		return ruvantage.Unknown
	}
	return r.Verdict()
}

// RUCheck asks RU probes about the best-ranked alive endpoints that have no fresh cached
// result, and stores the answers in RUCachePath. Network trouble is never an error: the
// stage just checks fewer endpoints; only local file errors are returned.
func RUCheck(ctx context.Context, dir string, opt RUCheckOptions, now time.Time) (RUCheckStats, error) {
	if opt.TTL <= 0 {
		opt.TTL = ruvantage.DefaultTTL
	}
	st := RUCheckStats{Via: opt.Checker.Name()}
	alive, err := readJSONL(AlivePath(dir))
	if err != nil {
		return st, fmt.Errorf("read alive (run validate/merge first): %w", err)
	}
	hist, err := LoadHistory(HistoryPath(dir))
	if err != nil {
		return st, err
	}
	cache := ruvantage.Load(RUCachePath(dir))
	cache.Expire(opt.TTL, now)
	st.Cached = len(cache)

	// Same order publish will use, minus the ASN signals (country from the egress report only;
	// no mmdb needed).
	var items []ranked
	for _, c := range alive {
		cfg, err := vless.Parse(c.URI)
		if err != nil || !cfg.AppAccepts() {
			continue
		}
		cc := geo.NormalizeCC(c.ExitCC)
		if excludedMain[cc] {
			continue // never in the main lists
		}
		items = append(items, ranked{Candidate: c, CC: cc, Streak: streak(hist, c.Key),
			Score: RankScore(Signals{Cfg: cfg, Whitelist: opt.Whitelist, CIDR: opt.Whitelist.HasIP(serverIP(c)),
				RUChecked: c.RUChecked, Transfer: c.Transfer, RU: ruVerdict(cache, c, opt.TTL, now)})})
	}
	Rank(items)
	var targets []ruvantage.Target
	for _, it := range items {
		if t, ok := ruTarget(it.Candidate); ok {
			targets = append(targets, t)
		}
	}
	due := cache.Due(targets, opt.Max, opt.TTL, now)
	st.Due = len(due)
	if len(due) > 0 {
		cctx := ctx
		if opt.Budget > 0 {
			var cancel context.CancelFunc
			cctx, cancel = context.WithTimeout(ctx, opt.Budget)
			defer cancel()
		}
		res, rs := opt.Checker.Check(cctx, due)
		cache.Merge(res)
		st.RunStats = rs
	}
	if err := cache.Save(RUCachePath(dir)); err != nil {
		return st, err
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	return st, os.WriteFile(RUStatsPath(dir), append(b, '\n'), 0o644)
}

func readRUStats(dir string) (RUCheckStats, bool) {
	var s RUCheckStats
	b, err := os.ReadFile(RUStatsPath(dir))
	if err != nil || json.Unmarshal(b, &s) != nil {
		return s, false
	}
	return s, true
}

// ruSummary feeds the RU-vantage lines of meta.json / stats.md.
type ruSummary struct {
	have      bool // the check ran this time or earlier (cache or run stats present)
	haveRun   bool
	run       RUCheckStats
	main, all map[ruvantage.Verdict]int
}

func ruSummarize(dir string, haveCache bool, main, all []ranked) ruSummary {
	s := ruSummary{main: map[ruvantage.Verdict]int{}, all: map[ruvantage.Verdict]int{}}
	s.run, s.haveRun = readRUStats(dir)
	s.have = haveCache || s.haveRun
	for _, it := range main {
		s.main[it.RU]++
	}
	for _, it := range all {
		s.all[it.RU]++
	}
	return s
}

func (s ruSummary) row() string {
	r := fmt.Sprintf("| RU TCP check (alive) | blocked %d, partial %d, ok %d, unchecked %d; vless.txt blocked %d |\n",
		s.all[ruvantage.Blocked], s.all[ruvantage.Partial], s.all[ruvantage.OK], s.all[ruvantage.Unknown], s.main[ruvantage.Blocked])
	if s.haveRun {
		r += fmt.Sprintf("| RU TCP check (this run) | %d of %d checked via %s", s.run.Checked, s.run.Due, s.run.Via)
		if s.run.RateLimited {
			r += ", rate limited"
		}
		if s.run.Note != "" {
			r += ", " + s.run.Note
		}
		r += " |\n"
	}
	return r
}
