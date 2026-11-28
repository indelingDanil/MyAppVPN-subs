package pipeline

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/indelingDanil/MyAppVPN-subs/internal/vless"
)

// ValidateOptions tune validate.
type ValidateOptions struct {
	RegistryDir string
	TCPTimeout  time.Duration
	TCPWorkers  int
	SkipXray    bool
	XrayKnife   string
	XKThreads   int
	XKTimeoutMs int
	XKURL       string
	MaxXray     int  // 0 = xray-test every TCP-alive config (default); >0 = only the best N (local use)
	XKRealIP    bool // ask xray-knife for the egress IP + country (one extra request per config)
	Shard       int  // this shard, 0..Shards-1
	Shards      int  // 0/1 = unsharded (state updated in place); >1 = result left in <dir>/shards/<Shard>/ for Merge

	// Transfer stage (after xray): pull TransferKB through each of the best TransferMax
	// xray-alive configs. A short generate_204 passes even where RU TSPU freezes a flow after
	// ~16–20 KB; a ≥64 KB body is the community test for that. From US runners it cannot see
	// RU blocking, but it does catch nodes that stall, throttle or break on real downloads.
	TransferMax int    // configs per shard (best first); 0 = stage off
	TransferURL string // plain file URL serving at least TransferKB*1000 bytes
	TransferKB  int    // body size to pull (xray-knife --amount, KB = 1000 bytes)
	TransferSec int    // measurement window per config (xray-knife --speedtest-timeout, s)
}

// ValidateResult summarises a validate run.
type ValidateResult struct {
	Candidates, TCPAlive, XrayTested, Alive int
	TransferTested, TransferOK              int
}

// Validate runs the liveness checks (no speed filtering: runners are in US/EU, users in RU).
// Unsharded, it writes <dir>/alive.jsonl and updates history and per-source alive stats.
// With opt.Shards > 1 it tests only its own shard and leaves the result for Merge.
func Validate(ctx context.Context, dir string, opt ValidateOptions, now time.Time) (ValidateResult, error) {
	var res ValidateResult
	if opt.Shards > MaxShards || (opt.Shards > 1 && (opt.Shard < 0 || opt.Shard >= opt.Shards)) {
		return res, fmt.Errorf("bad shard %d of %d", opt.Shard, opt.Shards)
	}
	all, err := readJSONL(CandidatesPath(dir))
	if err != nil {
		return res, fmt.Errorf("read candidates (run collect first): %w", err)
	}
	cands := filterShard(all, opt.Shard, opt.Shards)
	res.Candidates = len(cands)
	if opt.Shards > 1 {
		log.Printf("validate: shard %d/%d: %d of %d candidates", opt.Shard, opt.Shards, len(cands), len(all))
	}
	hist, err := LoadHistory(HistoryPath(dir)) // read-only here (ordering for --max-xray)
	if err != nil {
		return res, err
	}

	// Stage 1: TCP connect.
	alive := tcpStage(ctx, cands, opt.TCPTimeout, opt.TCPWorkers)
	res.TCPAlive = len(alive)
	log.Printf("validate: TCP stage %d/%d alive", len(alive), len(cands))

	// Stage 2: real delay through xray-knife.
	if !opt.SkipXray {
		// Prefer historically stable, pinned, fast-to-connect configs if a cap is set.
		sort.SliceStable(alive, func(i, j int) bool {
			hi, hj := streak(hist, alive[i].Key), streak(hist, alive[j].Key)
			if hi != hj {
				return hi > hj
			}
			if alive[i].Pinned != alive[j].Pinned {
				return alive[i].Pinned
			}
			return alive[i].TCPms < alive[j].TCPms
		})
		if opt.MaxXray > 0 && len(alive) > opt.MaxXray {
			log.Printf("validate: --max-xray %d: %d TCP-alive configs left untested", opt.MaxXray, len(alive)-opt.MaxXray)
			alive = alive[:opt.MaxXray]
		}
		res.XrayTested = len(alive)
		passed, err := xrayStage(ctx, dir, alive, opt)
		if err != nil {
			return res, fmt.Errorf("xray-knife stage: %w (use --skip-xray for TCP-only)", err)
		}
		alive = passed

		// Stage 3: transfer check on the best of the survivors (never drops a config).
		if opt.TransferMax > 0 {
			res.TransferTested, res.TransferOK, err = transferStage(ctx, dir, alive, hist, opt)
			if err != nil {
				// Ranking signal only: a broken transfer run must not cost us the shard.
				log.Printf("validate: transfer stage failed: %v — configs left untested", err)
			}
			log.Printf("validate: transfer stage %d/%d ok", res.TransferOK, res.TransferTested)
		}
	}
	res.Alive = len(alive)

	if opt.Shards > 1 {
		fp, err := candidatesFingerprint(dir)
		if err != nil {
			return res, err
		}
		return res, writeShard(dir, ShardMeta{
			Shard: opt.Shard, Shards: opt.Shards, Fingerprint: fp,
			Candidates: res.Candidates, TCPAlive: res.TCPAlive, XrayTested: res.XrayTested,
			Alive: res.Alive, SkipXray: opt.SkipXray,
			TransferTested: res.TransferTested, TransferOK: res.TransferOK,
		}, alive)
	}
	st := ValidateStats{Candidates: res.Candidates, TCPAlive: res.TCPAlive, XrayTested: res.XrayTested,
		Alive: res.Alive, SkipXray: opt.SkipXray, Shards: 1,
		TransferTested: res.TransferTested, TransferOK: res.TransferOK}
	return res, applyResults(dir, opt.RegistryDir, cands, alive, true, st, now)
}

func streak(h History, k string) int {
	if e := h[k]; e != nil {
		return e.OKStreak
	}
	return 0
}

func tcpStage(ctx context.Context, cands []Candidate, timeout time.Duration, workers int) []Candidate {
	if workers <= 0 {
		workers = 300
	}
	type r struct {
		ok bool
		ip string
		ms int
	}
	out := make([]r, len(cands))
	d := net.Dialer{Timeout: timeout}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				c := cands[i]
				start := time.Now()
				cctx, cancel := context.WithTimeout(ctx, timeout+time.Second)
				conn, err := d.DialContext(cctx, "tcp", net.JoinHostPort(c.Host, strconv.Itoa(c.Port)))
				cancel()
				if err != nil {
					continue
				}
				ip := ""
				if ta, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
					ip = ta.IP.String()
				}
				conn.Close()
				ms := int(time.Since(start).Milliseconds())
				if ms < 1 {
					ms = 1
				}
				out[i] = r{true, ip, ms}
			}
		}()
	}
	for i := range cands {
		if ctx.Err() != nil {
			break
		}
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	var alive []Candidate
	for i, c := range cands {
		if out[i].ok {
			c.IP, c.TCPms = out[i].ip, out[i].ms
			alive = append(alive, c)
		}
	}
	return alive
}

// xrayStage tests each config through a real xray core using xray-knife (see runXrayKnife,
// plus --rip): one GET of opt.XKURL (generate_204) within XKTimeoutMs. Alive = xray-knife
// status "passed"; DelayMs is the delay it reports for that request.
func xrayStage(ctx context.Context, dir string, cands []Candidate, opt ValidateOptions) ([]Candidate, error) {
	if len(cands) == 0 {
		return nil, nil
	}
	// Budget: generous but bounded so a hung core can't eat the whole job.
	budget := time.Duration(len(cands)/max(opt.XKThreads, 1)+2)*time.Duration(opt.XKTimeoutMs)*time.Millisecond*2 + 2*time.Minute
	results, _, err := runXrayKnife(ctx, filepath.Join(dir, "xk"), cands, opt,
		[]string{"--rip=" + strconv.FormatBool(opt.XKRealIP)}, budget)
	if err != nil {
		return nil, err
	}
	var passed []Candidate
	for _, r := range results {
		if !r.Passed {
			continue
		}
		i, ok := untag(r.Link)
		if !ok || i >= len(cands) {
			continue
		}
		c := cands[i]
		c.DelayMs = r.Delay
		c.ExitIP = r.IP
		c.ExitCC = r.CC
		passed = append(passed, c)
	}
	return passed, nil
}

// transferStage re-tests the best opt.TransferMax configs of alive (same order as the
// --max-xray cap: streak, pinned, xray delay) with xray-knife's speed test, downloading
// opt.TransferKB from opt.TransferURL through each one:
//
//	xray-knife http … --speedtest --speedtest-url URL --amount KB --speedtest-timeout S --rip=false
//
// It sets Transfer/DownMbps on those entries of alive in place and returns tested/ok counts.
// A config that now fails the probe itself counts as a transfer failure. If xray-knife dies
// early, configs it wrote nothing for stay untested (no verdict either way).
func transferStage(ctx context.Context, dir string, alive []Candidate, hist History, opt ValidateOptions) (tested, ok int, err error) {
	if len(alive) == 0 || opt.TransferMax <= 0 {
		return 0, 0, nil
	}
	order := make([]int, len(alive))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(x, y int) bool {
		a, b := alive[order[x]], alive[order[y]]
		if sa, sb := streak(hist, a.Key), streak(hist, b.Key); sa != sb {
			return sa > sb
		}
		if a.Pinned != b.Pinned {
			return a.Pinned
		}
		return a.DelayMs < b.DelayMs
	})
	if len(order) > opt.TransferMax {
		log.Printf("validate: --transfer-max %d: %d xray-alive configs not transfer-tested", opt.TransferMax, len(order)-opt.TransferMax)
		order = order[:opt.TransferMax]
	}
	sub := make([]Candidate, len(order))
	for k, i := range order {
		sub[k] = alive[i]
	}
	window := time.Duration(max(opt.TransferSec, 1)) * time.Second
	extra := []string{"--rip=false", "--speedtest",
		"--speedtest-url", opt.TransferURL,
		"--amount", strconv.Itoa(opt.TransferKB),
		"--speedtest-timeout", strconv.Itoa(max(opt.TransferSec, 1)),
	}
	// Each config: probe (≤ XKTimeoutMs) + one download window. Doubled as for the xray stage.
	per := time.Duration(opt.XKTimeoutMs)*time.Millisecond + window
	budget := time.Duration(len(sub)/max(opt.XKThreads, 1)+2)*per*2 + 2*time.Minute
	results, complete, err := runXrayKnife(ctx, filepath.Join(dir, "xk-transfer"), sub, opt, extra, budget)
	if err != nil {
		return 0, 0, err
	}
	verdict := make(map[int]xkResult, len(results))
	for _, r := range results {
		if k, found := untag(r.Link); found && k < len(sub) {
			verdict[k] = r
		}
	}
	amount := int64(opt.TransferKB) * 1000
	for k, i := range order {
		r, found := verdict[k]
		if !found && !complete {
			continue // run cut short: no verdict
		}
		tested++
		alive[i].DownMbps = r.Download
		if found && r.Passed && transferComplete(r.Download, window, amount) {
			alive[i].Transfer = TransferOK
			ok++
		} else {
			alive[i].Transfer = TransferFail
		}
	}
	return tested, ok, nil
}

// transferComplete reports whether a speed-test result means the whole body arrived.
// xray-knife returns the throughput of what moved within the window even when the transfer
// stalls (rate = bytes / time since first byte), and 0 only when nothing moved. So the bytes
// moved are at least mbps·window when the body did not finish; a body that finished gives
// mbps·window ≥ amount. A stall can pass only if it delivered ≥ amount·(1 − ttfb/window),
// e.g. ≥ 75% with a 3 s first byte in a 12 s window — far past the ~16–20 KB TSPU freeze.
func transferComplete(mbps float64, window time.Duration, amount int64) bool {
	if mbps <= 0 || amount <= 0 {
		return false
	}
	return mbps*1e6/8*window.Seconds() >= float64(amount)
}

// runXrayKnife is the exec hook for xray-knife (a variable so tests can fake the binary).
var runXrayKnifeCmd = func(ctx context.Context, bin, dir string, args []string) error {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "XRAY_KNIFE_HOME="+dir)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// runXrayKnife tests cands in one xray-knife batch run inside workDir:
//
//	xray-knife http -f in.txt -o res.jsonl -x jsonl -t N -d MS --timeout MS -u URL -z xray
//	  --diagnose=false --dedup-semantic=false --sort=false --quiet <extra…>
//
// Each input link carries a tag remark (#mapps-<index>) so results map back to cands
// regardless of how xray-knife orders or re-serialises them. complete is false when
// xray-knife did not exit cleanly (its partial results are still returned).
func runXrayKnife(ctx context.Context, workDir string, cands []Candidate, opt ValidateOptions, extra []string, budget time.Duration) (results []xkResult, complete bool, err error) {
	bin, err := exec.LookPath(opt.XrayKnife)
	if err != nil {
		return nil, false, err
	}
	xkDir, err := filepath.Abs(workDir)
	if err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(xkDir, 0o755); err != nil {
		return nil, false, err
	}
	in := filepath.Join(xkDir, "in.txt")
	outPath := filepath.Join(xkDir, "res.jsonl")
	_ = os.Remove(outPath)
	var sb strings.Builder
	for i, c := range cands {
		sb.WriteString(c.URI + "#" + tag(i) + "\n")
	}
	if err := os.WriteFile(in, []byte(sb.String()), 0o644); err != nil {
		return nil, false, err
	}
	args := []string{"http",
		"-f", in, "-o", outPath, "-x", "jsonl",
		"-t", strconv.Itoa(opt.XKThreads),
		"-d", strconv.Itoa(opt.XKTimeoutMs),
		"--timeout", strconv.Itoa(opt.XKTimeoutMs),
		"-u", opt.XKURL,
		"-z", "xray",
		"--diagnose=false", "--dedup-semantic=false", "--sort=false",
		"--quiet",
	}
	args = append(args, extra...)
	cctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	log.Printf("validate: running %s %s (budget %s)", bin, strings.Join(args, " "), budget.Round(time.Second))
	runErr := runXrayKnifeCmd(cctx, bin, xkDir, args)
	results, perr := parseXKResults(outPath)
	if perr != nil {
		if runErr != nil {
			return nil, false, fmt.Errorf("%v; results: %v", runErr, perr)
		}
		return nil, false, perr
	}
	if runErr != nil {
		log.Printf("validate: xray-knife exited with %v — using the %d results it wrote", runErr, len(results))
	}
	return results, runErr == nil, nil
}

const tagPrefix = "mapps-"

func tag(i int) string { return tagPrefix + strconv.Itoa(i) }

// untag finds our #mapps-<n> remark in a link (fragment may be percent-encoded or not).
func untag(link string) (int, bool) {
	_, frag, ok := strings.Cut(link, "#")
	if !ok {
		return 0, false
	}
	frag = vless.PercentDecode(frag)
	i := strings.Index(frag, tagPrefix)
	if i < 0 {
		return 0, false
	}
	digits := frag[i+len(tagPrefix):]
	j := 0
	for j < len(digits) && digits[j] >= '0' && digits[j] <= '9' {
		j++
	}
	n, err := strconv.Atoi(digits[:j])
	return n, err == nil
}

// xkResult is the subset of an xray-knife jsonl record we use.
type xkResult struct {
	Link     string
	Passed   bool
	Delay    int
	IP       string
	CC       string
	Download float64 // speed-test download, Mbps (0 when not run or nothing moved)
}

// parseXKResults reads xray-knife's jsonl output. Field names are matched loosely
// (case-insensitive, several aliases) so minor upstream renames don't break the bot.
func parseXKResults(path string) ([]xkResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []xkResult
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 4<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] != '{' {
			continue
		}
		var m map[string]any
		if json.Unmarshal([]byte(line), &m) != nil {
			continue
		}
		out = append(out, decodeXK(m))
	}
	return out, sc.Err()
}

func decodeXK(m map[string]any) xkResult {
	lm := map[string]any{}
	for k, v := range m {
		lm[strings.ToLower(k)] = v
	}
	str := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := lm[k].(string); ok && v != "" && v != "null" {
				return v
			}
		}
		return ""
	}
	num := func(keys ...string) int {
		for _, k := range keys {
			switch v := lm[k].(type) {
			case float64:
				return int(v)
			case string:
				if n, err := strconv.Atoi(strings.TrimSuffix(v, "ms")); err == nil {
					return n
				}
			}
		}
		return 0
	}
	r := xkResult{
		Link:  str("link", "config_link", "configlink", "config", "uri"),
		Delay: num("delay", "real_delay", "realdelay", "latency", "delay_ms"),
		IP:    str("ip", "real_ip", "realip", "exit_ip"),
		CC:    str("location", "country", "loc", "cc", "country_code"),
	}
	for _, k := range []string{"download", "download_speed", "downloadspeed"} {
		if v, ok := lm[k].(float64); ok && v > 0 {
			r.Download = v
			break
		}
	}
	status := strings.ToLower(str("status", "result", "grade"))
	switch {
	case status != "":
		r.Passed = status == "passed" || status == "ok" || status == "success"
	default:
		if b, ok := lm["passed"].(bool); ok {
			r.Passed = b
		} else {
			r.Passed = r.Delay > 0
		}
	}
	return r
}
