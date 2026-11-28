package pipeline

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/indelingDanil/MyAppVPN-subs/internal/geo"
	"github.com/indelingDanil/MyAppVPN-subs/internal/registry"
	"github.com/indelingDanil/MyAppVPN-subs/internal/ruvantage"
	"github.com/indelingDanil/MyAppVPN-subs/internal/vless"
)

// PublishOptions tune publish.
type PublishOptions struct {
	OutDir            string
	MMDB              string
	MaxPerFile        int
	PerCountry        int // cap per country in vless.txt
	PerCountryReality int // cap per country in reality.txt
	MinTotal          int
	PerHost           int    // max entries per server IP/host in vless.txt, reality.txt, mobile.txt (0 = unlimited)
	PerSNI            int    // max REALITY entries per SNI in vless.txt, reality.txt (0 = unlimited)
	PerASN            int    // max entries per server ASN in vless.txt, reality.txt (0 = unlimited)
	ASNMMDB           string // GeoLite2-ASN mmdb; empty = ASN unknown (no ASN score, cap or stats)
	SourcesUsed       int
	Whitelist         *Whitelist // RU mobile whitelist data (nil = built-in SNI list, no CIDR tagging)

	asnLookup func(ip string) (uint, string) // tests: replaces ASNMMDB
}

// PublishResult summarises a publish run.
type PublishResult struct {
	Total, Reality, TLS, RealityFile, Mobile int
	ByCountry                                map[string]int
	All                                      int      // lines in all.txt (all parts)
	AllFiles                                 []string // all.txt, or all-1.txt, all-2.txt…
	AllBytes                                 int64
	CIDRHit                                  int // alive configs whose server IP is in a whitelisted network
}

// MaxFileBytes keeps every published file under the app's 1 MB limit.
const MaxFileBytes = 1000 * 1000

// Countries never published in the main files: UA (dropped by the app anyway) and RU (an RU
// exit is useless for bypassing RU blocks). RU still gets by-country/RU.txt (whitelist use).
var excludedMain = map[string]bool{"UA": true, "RU": true}

// excludedEverywhere are countries without a by-country file either.
var excludedEverywhere = map[string]bool{"UA": true}

type ranked struct {
	Candidate
	CC     string
	Streak int
	Score  int    // rank score: Score(signals) in survive.go
	SNI    string // lowercased TLS/REALITY server name
	CIDR   bool   // server IP is in a whitelisted network (see Whitelist)
	ASN    uint   // server (entry) IP's autonomous system, 0 = unknown
	ASOrg  string
	RU     ruvantage.Verdict
	Line   string
}

// Rank orders configs: score desc (RankScore, survive.go), then
// reality before tls inside an equal-score bucket, then ok_streak desc, then delay asc
// (xray delay when known, TCP connect time otherwise), then key for determinism.
func Rank(items []ranked) {
	sort.SliceStable(items, func(i, j int) bool {
		a, b := items[i], items[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if (a.Security == "reality") != (b.Security == "reality") {
			return a.Security == "reality"
		}
		if a.Streak != b.Streak {
			return a.Streak > b.Streak
		}
		da, db := a.delay(), b.delay()
		if da != db {
			return da < db
		}
		return a.Key < b.Key
	})
}

func (r ranked) delay() int {
	if r.DelayMs > 0 {
		return r.DelayMs
	}
	if r.TCPms > 0 {
		return 10000 + r.TCPms // TCP-only results sort after real-delay ones
	}
	return 1 << 30
}

// Publish writes the output tree (see README for the file contract).
func Publish(dir string, opt PublishOptions, now time.Time) (PublishResult, error) {
	res := PublishResult{ByCountry: map[string]int{}}
	alive, err := readJSONL(AlivePath(dir))
	if err != nil {
		return res, fmt.Errorf("read alive (run validate first): %w", err)
	}
	hist, err := LoadHistory(HistoryPath(dir))
	if err != nil {
		return res, err
	}
	db, err := geo.Open(opt.MMDB)
	if err != nil {
		return res, fmt.Errorf("open mmdb: %w", err)
	}
	defer db.Close()
	asnOf := opt.asnLookup
	if asnOf == nil {
		adb, err := geo.Open(opt.ASNMMDB)
		if err != nil {
			return res, fmt.Errorf("open asn mmdb: %w", err)
		}
		defer adb.Close()
		asnOf = adb.ASN
	}
	ruCache := ruvantage.Load(RUCachePath(dir)) // empty when the RU check never ran

	var items []ranked
	for _, c := range alive {
		cfg, err := vless.Parse(c.URI)
		if err != nil || !cfg.AppAccepts() { // defence in depth: never publish what the app drops
			continue
		}
		cc := geo.NormalizeCC(c.ExitCC)
		if cc == geo.Unknown && c.ExitIP != "" {
			cc = db.Country(c.ExitIP)
		}
		if cc == geo.Unknown && c.IP != "" {
			cc = db.Country(c.IP)
		}
		if cc == geo.Unknown {
			cc = db.Country(c.Host) // literal IP hosts
		}
		// ASN of the entry IP (what RU DPI sees), not of the egress.
		entry := c.IP
		if entry == "" {
			entry = c.Host
		}
		asn, org := asnOf(entry)
		sni := SNIOf(cfg)
		hit := opt.Whitelist.HasIP(serverIP(c))
		if hit {
			res.CIDRHit++
		}
		ru := ruVerdict(ruCache, c, ruvantage.DefaultTTL, now)
		score := RankScore(Signals{Cfg: cfg, Whitelist: opt.Whitelist, CIDR: hit, ASN: asn,
			RUChecked: c.RUChecked, Transfer: c.Transfer, RU: ru})
		items = append(items, ranked{Candidate: c, CC: cc, Streak: streak(hist, c.Key),
			Score: score, SNI: sni, CIDR: hit, ASN: asn, ASOrg: org, RU: ru})
	}
	Rank(items)

	// Stable-per-run numbering per security, in rank order, shared by every file.
	counters := map[string]int{}
	for i := range items {
		counters[items[i].Security]++
		cfg, _ := vless.Parse(items[i].URI)
		items[i].Line = cfg.WithRemark(geo.Remark(items[i].CC, items[i].Security, counters[items[i].Security]))
	}

	byCountry := map[string][]ranked{}
	for _, it := range items {
		if !excludedEverywhere[it.CC] && len(byCountry[it.CC]) < opt.MaxPerFile {
			byCountry[it.CC] = append(byCountry[it.CC], it)
		}
	}
	notExcluded := func(it ranked) bool { return !excludedMain[it.CC] }
	main := pickRelaxed(items, caps{max: opt.MaxPerFile, perCountry: opt.PerCountry, perHost: opt.PerHost, perSNI: opt.PerSNI, perASN: opt.PerASN}, opt.MinTotal, notExcluded)
	reality := pickRelaxed(items, caps{max: opt.MaxPerFile, perCountry: opt.PerCountryReality, perHost: opt.PerHost, perSNI: opt.PerSNI, perASN: opt.PerASN}, opt.MinTotal,
		func(it ranked) bool { return notExcluded(it) && it.Security == "reality" })
	perCC := map[string]int{}
	for _, it := range main {
		perCC[it.CC]++
	}
	// mobile.txt (see isMobile): RU-checked whitelist entries and CIDR hits first, RU exits
	// included (UA not), RU-vantage blocked never, per-host cap only.
	mobile := pick(mobileFirst(items), caps{max: opt.MaxPerFile, perHost: opt.PerHost},
		func(it ranked) bool { return !excludedEverywhere[it.CC] && isMobile(it, opt.Whitelist) })
	if len(main) < opt.MinTotal {
		return res, fmt.Errorf("only %d configs for vless.txt (< --min-total %d); refusing to overwrite the published lists", len(main), opt.MinTotal)
	}

	out := opt.OutDir
	if err := os.RemoveAll(filepath.Join(out, "by-country")); err != nil {
		return res, err
	}
	if err := os.MkdirAll(filepath.Join(out, "by-country"), 0o755); err != nil {
		return res, err
	}
	if err := writeList(out, "vless", main); err != nil {
		return res, err
	}
	if err := writeList(out, "reality", reality); err != nil {
		return res, err
	}
	if err := writeList(out, "mobile", mobile); err != nil {
		return res, err
	}
	// all.txt: every alive config the bot publishes anywhere (all countries except UA), same
	// order and remarks, no line cap. Split into all-1.txt, all-2.txt… only past GitHub's limit.
	var all []ranked
	for _, it := range items {
		if !excludedEverywhere[it.CC] {
			all = append(all, it)
		}
	}
	res.All = len(all)
	if res.AllFiles, res.AllBytes, err = writeAll(out, lines(all)); err != nil {
		return res, err
	}
	ccs := make([]string, 0, len(byCountry))
	for cc, list := range byCountry {
		if err := writeText(filepath.Join(out, "by-country", cc+".txt"), lines(list)); err != nil {
			return res, err
		}
		res.ByCountry[cc] = len(list)
		ccs = append(ccs, cc)
	}
	sort.Strings(ccs)

	for _, it := range main {
		if it.Security == "reality" {
			res.Reality++
		} else {
			res.TLS++
		}
	}
	res.Total, res.RealityFile, res.Mobile = len(main), len(reality), len(mobile)

	excluded := readExcluded(dir)
	sourcesUsed := opt.SourcesUsed
	if sourcesUsed < 0 {
		sourcesUsed = countSourcesUsed(dir, now)
	}
	counts := map[string]any{
		"total":      res.Total,
		"reality":    res.Reality,
		"tls":        res.TLS,
		"by_country": res.ByCountry,
		"published":  res.All,
		"mobile":     res.Mobile,
		"cidr_hit":   res.CIDRHit,
	}
	vst, haveVST := readValidateStats(dir)
	if haveVST {
		counts["collected"] = vst.Candidates
		counts["tcp_alive"] = vst.TCPAlive
		if vst.SkipXray {
			counts["xray_tested"], counts["xray_alive"] = nil, nil
		} else {
			counts["xray_tested"], counts["xray_alive"] = vst.XrayTested, vst.Alive
		}
		if vst.TransferTested > 0 {
			counts["transfer_tested"], counts["transfer_ok"] = vst.TransferTested, vst.TransferOK
		}
	}
	ru := ruSummarize(dir, len(ruCache) > 0, main, items)
	if ru.have {
		counts["ru_tcp"] = map[string]any{
			"alive_ok": ru.all[ruvantage.OK], "alive_partial": ru.all[ruvantage.Partial],
			"alive_blocked": ru.all[ruvantage.Blocked], "alive_unchecked": ru.all[ruvantage.Unknown],
			"vless_blocked": ru.main[ruvantage.Blocked], "checked_this_run": ru.run.Checked,
		}
	}
	files := map[string]int{
		"vless.txt":   len(main),
		"reality.txt": len(reality),
		"mobile.txt":  len(mobile),
	}
	if len(res.AllFiles) == 1 {
		files["all.txt"] = res.All
	}
	meta := map[string]any{
		"schema":       1,
		"updated_at":   now.Format(time.RFC3339),
		"counts":       counts,
		"sources_used": sourcesUsed,
		"files":        files,
		"all_files":    res.AllFiles,
		"alive_total":  len(items),
		"excluded":     excluded,
	}
	if haveVST {
		meta["validate"] = map[string]any{
			"shards":         vst.Shards,
			"shards_missing": append([]int{}, vst.ShardsMissing...),
			"untested":       vst.Untested,
			"xray_skipped":   vst.SkipXray,
		}
	}
	mb, _ := json.MarshalIndent(meta, "", "  ")
	if err := os.WriteFile(filepath.Join(out, "meta.json"), append(mb, '\n'), 0o644); err != nil {
		return res, err
	}
	sm := statsMD(statsInput{res: res, realityFile: len(reality), alive: len(items), sources: sourcesUsed,
		ccs: ccs, perCC: perCC, excluded: excluded, vst: vst, haveVST: haveVST, ru: ru, now: now, topASN: topASNs(main, 10)})
	if err := os.WriteFile(filepath.Join(out, "stats.md"), []byte(sm), 0o644); err != nil {
		return res, err
	}
	if err := os.WriteFile(filepath.Join(out, "README.md"), []byte(outputReadme), 0o644); err != nil {
		return res, err
	}
	// Carry state to the output branch so the next run (and weekly discover) can read it.
	for _, p := range []string{SourcesStatePath(dir), HistoryPath(dir), RUCachePath(dir)} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		dst := filepath.Join(out, "state", filepath.Base(p))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return res, err
		}
		if err := os.WriteFile(dst, b, 0o644); err != nil {
			return res, err
		}
	}
	return res, nil
}

func lines(list []ranked) []string {
	out := make([]string, len(list))
	for i, it := range list {
		out[i] = it.Line
	}
	return out
}

// writeList writes <name>.txt and <name>.b64.
func writeList(out, name string, list []ranked) error {
	ls := lines(list)
	if err := writeText(filepath.Join(out, name+".txt"), ls); err != nil {
		return err
	}
	// b64 is ~4/3 of the text; trim further if needed.
	for len(ls) > 0 && base64.StdEncoding.EncodedLen(len(strings.Join(ls, "\n"))+1) > MaxFileBytes {
		ls = ls[:len(ls)-1]
	}
	body := strings.Join(ls, "\n")
	if body != "" {
		body += "\n" // an empty list stays empty so the .b64 still decodes to its .txt
	}
	enc := base64.StdEncoding.EncodeToString([]byte(body))
	return os.WriteFile(filepath.Join(out, name+".b64"), []byte(enc+"\n"), 0o644)
}

func writeText(path string, ls []string) error {
	for len(ls) > 0 && len(strings.Join(ls, "\n"))+1 > MaxFileBytes {
		ls = ls[:len(ls)-1]
	}
	body := strings.Join(ls, "\n")
	if body != "" {
		body += "\n"
	}
	return os.WriteFile(path, []byte(body), 0o644)
}

func countSourcesUsed(dir string, now time.Time) int {
	var srcs []registry.Source
	b, err := os.ReadFile(SourcesStatePath(dir))
	if err != nil || json.Unmarshal(b, &srcs) != nil {
		return 0
	}
	n := 0
	for _, s := range srcs {
		if !s.LastOK.IsZero() && now.Sub(s.LastOK) < 6*time.Hour && s.YieldValid > 0 {
			n++
		}
	}
	return n
}

// AllPartBytes bounds each all*.txt / all*.b64 file under GitHub's 100 MB hard file limit
// (the .b64 twin is the larger one, so parts are cut on its size).
const AllPartBytes = 95 * 1000 * 1000

// AllWarnBytes: above this stats.md warns that all.txt is getting heavy for clients.
const AllWarnBytes = 10 * 1000 * 1000

// jsDelivr does not serve GitHub files larger than this.
const jsDelivrMaxBytes = 20 * 1000 * 1000

// writeAll writes every line to all.txt + all.b64, or to all-1.txt/.b64, all-2.txt/.b64… when
// one file would exceed partBytes. Old all*.txt / all*.b64 files are removed first. It returns
// the .txt names written and their total size.
func writeAll(out string, ls []string, partBytes ...int) ([]string, int64, error) {
	limit := AllPartBytes
	if len(partBytes) > 0 && partBytes[0] > 0 {
		limit = partBytes[0]
	}
	for _, pat := range []string{"all.txt", "all.b64", "all-*.txt", "all-*.b64"} {
		old, _ := filepath.Glob(filepath.Join(out, pat))
		for _, p := range old {
			if err := os.Remove(p); err != nil {
				return nil, 0, err
			}
		}
	}
	// Greedy split on the encoded size of each part.
	var parts [][]string
	start, size := 0, 0
	for i, l := range ls {
		n := len(l) + 1
		if i > start && base64.StdEncoding.EncodedLen(size+n) > limit {
			parts = append(parts, ls[start:i])
			start, size = i, 0
		}
		size += n
	}
	parts = append(parts, ls[start:]) // also the single empty part when there are no lines
	var names []string
	var total int64
	for i, p := range parts {
		name := "all"
		if len(parts) > 1 {
			name = fmt.Sprintf("all-%d", i+1)
		}
		body := strings.Join(p, "\n")
		if body != "" {
			body += "\n"
		}
		if err := os.WriteFile(filepath.Join(out, name+".txt"), []byte(body), 0o644); err != nil {
			return nil, 0, err
		}
		enc := base64.StdEncoding.EncodeToString([]byte(body))
		if err := os.WriteFile(filepath.Join(out, name+".b64"), []byte(enc+"\n"), 0o644); err != nil {
			return nil, 0, err
		}
		names = append(names, name+".txt")
		total += int64(len(body))
	}
	return names, total, nil
}

type statsInput struct {
	res                         PublishResult
	realityFile, alive, sources int
	ccs                         []string
	perCC                       map[string]int
	excluded                    []Excluded
	vst                         ValidateStats
	haveVST                     bool
	ru                          ruSummary
	now                         time.Time
	topASN                      []asnCount
}

type asnCount struct {
	ASN   uint
	Org   string
	Count int
}

// topASNs returns the n most frequent known ASNs in list (count desc, then ASN asc).
func topASNs(list []ranked, n int) []asnCount {
	idx := map[uint]int{}
	var out []asnCount
	for _, it := range list {
		if it.ASN == 0 {
			continue
		}
		i, ok := idx[it.ASN]
		if !ok {
			i = len(out)
			idx[it.ASN] = i
			out = append(out, asnCount{ASN: it.ASN, Org: it.ASOrg})
		}
		out[i].Count++
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].ASN < out[j].ASN
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func statsMD(in statsInput) string {
	res := in.res
	var b strings.Builder
	fmt.Fprintf(&b, "# MyAppVPN-subs — stats\n\nUpdated: **%s**\n\n", in.now.Format("2006-01-02 15:04 UTC"))
	fmt.Fprintf(&b, "| | |\n|---|---|\n")
	if in.haveVST {
		fmt.Fprintf(&b, "| collected (unique) | %d |\n", in.vst.Candidates)
		fmt.Fprintf(&b, "| TCP-alive | %d |\n", in.vst.TCPAlive)
		if in.vst.SkipXray {
			fmt.Fprintf(&b, "| xray-alive | skipped (TCP only) |\n")
		} else {
			fmt.Fprintf(&b, "| xray-alive | %d of %d tested |\n", in.vst.Alive, in.vst.XrayTested)
		}
		if in.vst.TransferTested > 0 {
			fmt.Fprintf(&b, "| transfer check ok | %d of %d tested |\n", in.vst.TransferOK, in.vst.TransferTested)
		}
	}
	fmt.Fprintf(&b, "| published (all.txt) | %d |\n", res.All)
	fmt.Fprintf(&b, "| vless.txt | %d (reality %d, tls %d) |\n", res.Total, res.Reality, res.TLS)
	fmt.Fprintf(&b, "| reality.txt | %d |\n", in.realityFile)
	fmt.Fprintf(&b, "| mobile.txt (whitelist IP any port, 443 + whitelist SNI, or RU-checked whitelist list; never RU-blocked) | %d |\n", res.Mobile)
	fmt.Fprintf(&b, "| server IP in RU whitelist networks | %d |\n", res.CIDRHit)
	fmt.Fprintf(&b, "| alive (all countries) | %d |\n", in.alive)
	fmt.Fprintf(&b, "| sources used | %d |\n", in.sources)
	if in.haveVST && in.vst.Shards > 1 {
		fmt.Fprintf(&b, "| validate shards | %d |\n", in.vst.Shards)
	}
	if in.ru.have {
		b.WriteString(in.ru.row())
	}
	b.WriteString("\n")
	if in.haveVST && len(in.vst.ShardsMissing) > 0 {
		fmt.Fprintf(&b, "> ⚠️ Validate shards %v did not finish: %d configs were not tested this run.\n\n", in.vst.ShardsMissing, in.vst.Untested)
	}
	if len(res.AllFiles) > 1 {
		fmt.Fprintf(&b, "> ⚠️ all.txt is split into %s (%.1f MB in total, GitHub's file limit is 100 MB).\n\n", strings.Join(res.AllFiles, ", "), float64(res.AllBytes)/1e6)
	} else if res.AllBytes > AllWarnBytes {
		fmt.Fprintf(&b, "> ⚠️ all.txt is %.1f MB: heavy for phone clients.", float64(res.AllBytes)/1e6)
		if res.AllBytes > jsDelivrMaxBytes {
			b.WriteString(" jsDelivr does not serve files over 20 MB, use the githack or GitHub raw link.")
		}
		b.WriteString("\n\n")
	}
	fmt.Fprintf(&b, "| Country | by-country file | in vless.txt |\n|---|---:|---:|\n")
	for _, cc := range in.ccs {
		fmt.Fprintf(&b, "| %s %s | %d | %d |\n", geo.Flag(cc), cc, res.ByCountry[cc], in.perCC[cc])
	}
	if len(in.topASN) > 0 {
		fmt.Fprintf(&b, "\n## Top ASNs in vless.txt\n\n| ASN | Organisation | in vless.txt | burned hoster |\n|---|---|---:|---|\n")
		for _, a := range in.topASN {
			burned := ""
			if h, ok := BurnedHosters[a.ASN]; ok {
				burned = "yes"
				if !h.High {
					burned = "suspect"
				}
			}
			org := strings.NewReplacer("|", "/", "\n", " ").Replace(a.Org)
			fmt.Fprintf(&b, "| AS%d | %s | %d | %s |\n", a.ASN, org, a.Count, burned)
		}
	}
	if len(in.excluded) > 0 {
		fmt.Fprintf(&b, "\n## Excluded sources (%d)\n\n| Source | Reason |\n|---|---|\n", len(in.excluded))
		for _, e := range in.excluded {
			pin := ""
			if e.Pinned {
				pin = " (pinned)"
			}
			fmt.Fprintf(&b, "| %s%s | %s |\n", e.URL, pin, e.Reason)
		}
	}
	return b.String()
}

const outputReadme = `# MyAppVPN-subs — output

Auto-generated branch (force-pushed every run, history is not kept).
Source code, docs and disclaimer: https://github.com/indelingDanil/MyAppVPN-subs (branch ` + "`main`" + `).

Files: vless.txt / vless.b64 (main list), reality.txt / reality.b64, mobile.txt / mobile.b64 (server IP in an RU-whitelist network on any port, port 443 + RU-whitelist SNI, or an entry of an RU-checked whitelist list; never one the RU TCP check found blocked), by-country/<CC>.txt,
all.txt / all.b64 (every alive config, no line cap), meta.json, stats.md.

RU mobile whitelist data (networks, IPs, SNI domains): hxehex/russia-mobile-internet-whitelist
(https://github.com/hxehex/russia-mobile-internet-whitelist, MIT), mirrored by kort0881/russia-whitelist (MIT).
`
