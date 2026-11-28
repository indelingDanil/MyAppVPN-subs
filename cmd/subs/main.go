// Command subs discovers, collects, validates and publishes public VLESS subscriptions for
// the MyAppVPN Android client.
//
//	subs discover --registry registry [--state work/state/sources.json]
//	subs collect  --dir work [--registry registry] [--pinned-only]
//	subs shards   --dir work [--per-shard 3000] [--max-shards 20]   (prints the shard count)
//	subs validate --dir work [--xray-knife ./xray-knife | --skip-xray] [--shard i --shards N]
//	subs merge    --dir work [--registry registry]   (combine validate shards → alive.jsonl + state)
//	subs rucheck  --dir work [--max 100] [--whitelist wl] [--checkhost]  (optional: TCP-check top endpoints from RU probes)
//	subs publish  --dir work [--out work/out] [--mmdb GeoLite2-Country.mmdb] [--asn-mmdb GeoLite2-ASN.mmdb] [--whitelist wl]
//	subs check    --out work/out   (verify the published tree against the app contract)
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"time"

	"github.com/indelingDanil/MyAppVPN-subs/internal/discover"
	"github.com/indelingDanil/MyAppVPN-subs/internal/fetch"
	"github.com/indelingDanil/MyAppVPN-subs/internal/gh"
	"github.com/indelingDanil/MyAppVPN-subs/internal/pipeline"
	"github.com/indelingDanil/MyAppVPN-subs/internal/registry"
	"github.com/indelingDanil/MyAppVPN-subs/internal/ruvantage"
)

func usage() {
	fmt.Fprintln(os.Stderr, "usage: subs <discover|collect|shards|validate|merge|rucheck|publish|check> [flags]  (subs <stage> -h for flags)")
	os.Exit(2)
}

func main() {
	log.SetFlags(log.Ltime)
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	now := time.Now().UTC().Truncate(time.Second)
	stage, args := os.Args[1], os.Args[2:]
	var err error
	switch stage {
	case "discover":
		err = runDiscover(ctx, args, now)
	case "collect":
		err = runCollect(ctx, args, now)
	case "shards":
		fs := flag.NewFlagSet("shards", flag.ExitOnError)
		dir := fs.String("dir", "work", "work directory")
		per := fs.Int("per-shard", 3000, "target candidates per validate shard")
		maxN := fs.Int("max-shards", 20, "upper bound on shards (past it each shard gets more; nothing is dropped)")
		_ = fs.Parse(args)
		var n int
		if n, err = pipeline.CountCandidates(*dir); err == nil {
			fmt.Println(pipeline.ShardCount(n, *per, *maxN))
		}
	case "validate":
		err = runValidate(ctx, args, now)
	case "merge":
		fs := flag.NewFlagSet("merge", flag.ExitOnError)
		dir := fs.String("dir", "work", "work directory (candidates.jsonl, state/, shards/<i>/)")
		regDir := fs.String("registry", "registry", "registry directory (for per-source alive stats)")
		_ = fs.Parse(args)
		var res pipeline.MergeResult
		if res, err = pipeline.Merge(*dir, *regDir, now); err == nil {
			log.Printf("merge: shards=%d present=%v missing=%v candidates=%d tcp_alive=%d xray_tested=%d alive=%d untested=%d",
				res.Shards, res.Present, res.ShardsMissing, res.Candidates, res.TCPAlive, res.XrayTested, res.Alive, res.Untested)
		}
	case "rucheck":
		err = runRUCheck(ctx, args, now)
	case "publish":
		err = runPublish(args, now)
	case "check":
		fs := flag.NewFlagSet("check", flag.ExitOnError)
		out := fs.String("out", "work/out", "published directory to verify")
		_ = fs.Parse(args)
		if err = pipeline.Check(*out, 500); err == nil {
			log.Printf("check: %s OK", *out)
		}
	default:
		usage()
	}
	if err != nil {
		log.Fatalf("%s: %v", stage, err)
	}
}

func runDiscover(ctx context.Context, args []string, now time.Time) error {
	fs := flag.NewFlagSet("discover", flag.ExitOnError)
	regDir := fs.String("registry", "registry", "registry directory (sources.json, pinned.txt, blocklist.txt)")
	state := fs.String("state", "", "newer per-source stats to merge first (state/sources.json from the output branch)")
	opt := discover.DefaultOptions()
	fs.IntVar(&opt.Days, "days", opt.Days, "only repos pushed within N days")
	fs.IntVar(&opt.Pages, "pages", opt.Pages, "search pages per query")
	fs.IntVar(&opt.PerPage, "per-page", opt.PerPage, "search results per page")
	fs.IntVar(&opt.MaxRepos, "max-repos", opt.MaxRepos, "repos inspected per run")
	fs.IntVar(&opt.MaxProbes, "max-probes", opt.MaxProbes, "candidate URLs fetched per run")
	fs.IntVar(&opt.MaxRootProbes, "max-tree-calls", opt.MaxRootProbes, "git trees API calls per run")
	noSearch := fs.Bool("prune-only", false, "merge stats and prune, skip GitHub search")
	_ = fs.Parse(args)

	reg, err := registry.Load(*regDir, *state, now)
	if err != nil {
		return err
	}
	gone, revived := discover.RecheckDead(ctx, reg, fetch.New(), now)
	log.Printf("discover: re-checked dead sources: %d still gone (removed), %d revived", len(gone), len(revived))
	for _, u := range gone {
		log.Printf("  - %s (still gone)", u)
	}
	removed := reg.Prune(now)
	log.Printf("discover: pruned %d sources", len(removed))
	for _, u := range removed {
		log.Printf("  - %s", u)
	}
	if !*noSearch {
		token := os.Getenv("GITHUB_TOKEN")
		if token == "" {
			log.Printf("discover: GITHUB_TOKEN not set — unauthenticated (10 search/min, 60 req/h); use small caps")
		}
		client := gh.NewGitHub(token)
		res := discover.Run(ctx, client, reg, opt, now)
		log.Printf("discover: repos=%d candidates=%d probed=%d accepted=%d added=%d api_calls=%d",
			res.Repos, res.Candidates, res.Probed, res.Accepted, len(res.Added), client.Calls)
		for _, u := range res.Added {
			log.Printf("  + %s", u)
		}
		reg.Prune(now) // enforce the 300 cap after additions
	}
	return reg.SaveTo(*regDir)
}

func runCollect(ctx context.Context, args []string, now time.Time) error {
	fs := flag.NewFlagSet("collect", flag.ExitOnError)
	dir := fs.String("dir", "work", "work directory")
	var opt pipeline.CollectOptions
	fs.StringVar(&opt.RegistryDir, "registry", "registry", "registry directory")
	fs.IntVar(&opt.MaxCandidates, "max", 0, "cap on unique candidates, 0 = no cap (for quick local runs)")
	fs.IntVar(&opt.Workers, "workers", 16, "concurrent source fetches")
	fs.BoolVar(&opt.PinnedOnly, "pinned-only", false, "only fetch registry/pinned.txt sources")
	fs.IntVar(&opt.FreshnessCalls, "freshness-calls", 200, "max GitHub commits-API calls per run for source freshness (20 without GITHUB_TOKEN)")
	_ = fs.Parse(args)
	res, err := pipeline.Collect(ctx, *dir, opt, now)
	if err != nil {
		return err
	}
	log.Printf("collect: sources=%d ok=%d excluded=%d commit_api_calls=%d links=%d valid(per-source unique)=%d unique=%d resting(dead, skipped)=%d",
		res.Sources, res.SourcesOK, len(res.Excluded), res.CommitCalls, res.Links, res.Valid, res.Unique, res.Resting)
	for _, e := range res.Excluded {
		log.Printf("  excluded: %s — %s", e.URL, e.Reason)
	}
	return nil
}

func runValidate(ctx context.Context, args []string, now time.Time) error {
	fs := flag.NewFlagSet("validate", flag.ExitOnError)
	dir := fs.String("dir", "work", "work directory")
	var opt pipeline.ValidateOptions
	fs.StringVar(&opt.RegistryDir, "registry", "registry", "registry directory (for per-source alive stats)")
	fs.DurationVar(&opt.TCPTimeout, "tcp-timeout", 2*time.Second, "TCP connect timeout")
	fs.IntVar(&opt.TCPWorkers, "tcp-workers", 300, "concurrent TCP probes")
	fs.BoolVar(&opt.SkipXray, "skip-xray", false, "skip the xray-knife real-delay stage (keep TCP-alive configs)")
	fs.StringVar(&opt.XrayKnife, "xray-knife", "xray-knife", "path to the xray-knife binary")
	fs.IntVar(&opt.XKThreads, "xk-threads", 100, "xray-knife threads")
	fs.IntVar(&opt.XKTimeoutMs, "xk-timeout", 8000, "xray-knife max delay / timeout (ms)")
	fs.StringVar(&opt.XKURL, "xk-url", "https://www.gstatic.com/generate_204", "URL tested through each config")
	fs.IntVar(&opt.MaxXray, "max-xray", 0, "xray-test at most N TCP-alive configs (best first), 0 = all (for quick local runs)")
	fs.IntVar(&opt.Shard, "shard", 0, "this shard, 0..shards-1")
	fs.IntVar(&opt.Shards, "shards", 1, "split candidates into N shards by key hash; >1 leaves the result in <dir>/shards/<shard>/ for merge")
	fs.BoolVar(&opt.XKRealIP, "xk-rip", true, "let xray-knife report the egress IP/country (used for the remark)")
	fs.IntVar(&opt.TransferMax, "transfer-max", 150, "transfer-check at most N xray-alive configs per shard (best first), 0 = off")
	fs.StringVar(&opt.TransferURL, "transfer-url", "https://speed.cloudflare.com/__down?bytes=131072", "plain file downloaded through each config by the transfer check (must serve ≥ transfer-kb*1000 bytes)")
	fs.IntVar(&opt.TransferKB, "transfer-kb", 128, "transfer check body size, KB (1000 bytes); ≥64 to get past the ~16–20 KB TSPU freeze")
	fs.IntVar(&opt.TransferSec, "transfer-timeout", 12, "transfer check window per config, seconds")
	_ = fs.Parse(args)
	res, err := pipeline.Validate(ctx, *dir, opt, now)
	if err != nil {
		return err
	}
	log.Printf("validate: shard=%d/%d candidates=%d tcp_alive=%d xray_tested=%d alive=%d transfer_ok=%d/%d", opt.Shard, max(opt.Shards, 1), res.Candidates, res.TCPAlive, res.XrayTested, res.Alive, res.TransferOK, res.TransferTested)
	return nil
}

func runRUCheck(ctx context.Context, args []string, now time.Time) error {
	fs := flag.NewFlagSet("rucheck", flag.ExitOnError)
	dir := fs.String("dir", "work", "work directory (alive.jsonl, state/)")
	var opt pipeline.RUCheckOptions
	fs.IntVar(&opt.Max, "max", 100, "check at most N uncached server IP:ports per run, best-ranked first")
	fs.DurationVar(&opt.TTL, "ttl", ruvantage.DefaultTTL, "re-check an IP:port after this long")
	fs.DurationVar(&opt.Budget, "budget", 8*time.Minute, "wall-clock limit for the whole check")
	gp := &ruvantage.Globalping{Token: os.Getenv("GLOBALPING_TOKEN")}
	fs.IntVar(&gp.Probes, "probes", 2, "RU probes per target (each costs one Globalping test: 250/h anonymous, 500/h with GLOBALPING_TOKEN)")
	fs.IntVar(&gp.Concurrency, "concurrency", 4, "Globalping measurements in flight")
	fs.StringVar(&gp.BaseURL, "globalping-url", "", "Globalping API base (default https://api.globalping.io)")
	checkHost := fs.Bool("checkhost", false, "fall back to check-host.net (2 RU nodes) when Globalping is rate limited or failing")
	chMax := fs.Int("checkhost-max", 20, "at most N check-host.net targets per run")
	wlDir := fs.String("whitelist", "", "dir with RU mobile whitelist data (as publish): rank targets the way publish will")
	_ = fs.Parse(args)
	chain := ruvantage.Chain{Primary: gp}
	if *checkHost {
		chain.Fallback = &ruvantage.CheckHost{MaxTargets: *chMax}
	}
	opt.Checker = chain
	opt.Whitelist, _ = pipeline.LoadWhitelist(*wlDir)
	if gp.Token == "" {
		log.Printf("rucheck: GLOBALPING_TOKEN not set: anonymous (250 tests/hour per IP)")
	}
	st, err := pipeline.RUCheck(ctx, *dir, opt, now)
	if err != nil {
		return err
	}
	log.Printf("rucheck: via=%s cached=%d due=%d checked=%d errors=%d rate_limited=%v %s",
		st.Via, st.Cached, st.Due, st.Checked, st.Errors, st.RateLimited, st.Note)
	return nil
}

func runPublish(args []string, now time.Time) error {
	fs := flag.NewFlagSet("publish", flag.ExitOnError)
	dir := fs.String("dir", "work", "work directory")
	var opt pipeline.PublishOptions
	fs.StringVar(&opt.OutDir, "out", "", "output directory (default <dir>/out)")
	fs.StringVar(&opt.MMDB, "mmdb", "", "country mmdb (GeoLite2-Country / DB-IP lite); empty = all unknown")
	fs.IntVar(&opt.MaxPerFile, "max-lines", 500, "max lines per file")
	fs.IntVar(&opt.PerCountry, "per-country", 40, "max configs per country in vless.txt")
	fs.IntVar(&opt.PerCountryReality, "per-country-reality", 60, "max configs per country in reality.txt")
	fs.IntVar(&opt.PerHost, "per-host", 2, "max configs per server IP/host in vless.txt, reality.txt, mobile.txt (0 = unlimited)")
	fs.IntVar(&opt.PerSNI, "per-sni", 15, "max REALITY configs per SNI in vless.txt, reality.txt (0 = unlimited)")
	fs.IntVar(&opt.PerASN, "per-asn", 40, "max configs per server ASN in vless.txt, reality.txt (0 = unlimited; needs --asn-mmdb)")
	fs.StringVar(&opt.ASNMMDB, "asn-mmdb", "", "GeoLite2-ASN mmdb (burned-hoster / brand-SNI score, per-ASN cap); empty = ASN unknown")
	fs.IntVar(&opt.MinTotal, "min-total", 20, "refuse to publish when fewer configs survive (keeps the previous output)")
	fs.IntVar(&opt.SourcesUsed, "sources-used", -1, "override meta.json sources_used (default: from state)")
	wlDir := fs.String("whitelist", "", "dir with RU mobile whitelist data (cidrwhitelist.txt, ipwhitelist.txt, whitelist.txt); missing files are skipped")
	_ = fs.Parse(args)
	if opt.OutDir == "" {
		opt.OutDir = *dir + "/out"
	}
	var notes []string
	opt.Whitelist, notes = pipeline.LoadWhitelist(*wlDir)
	for _, n := range notes {
		log.Print(n)
	}
	res, err := pipeline.Publish(*dir, opt, now)
	if err != nil {
		return err
	}
	log.Printf("publish: vless.txt=%d (reality=%d tls=%d) reality.txt=%d mobile.txt=%d countries=%d → %s",
		res.Total, res.Reality, res.TLS, res.RealityFile, res.Mobile, len(res.ByCountry), opt.OutDir)
	log.Printf("publish: %d alive configs have their server IP in a whitelisted network", res.CIDRHit)
	return nil
}
