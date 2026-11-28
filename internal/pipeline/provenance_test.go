package pipeline

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/indelingDanil/MyAppVPN-subs/internal/fetch"
	"github.com/indelingDanil/MyAppVPN-subs/internal/registry"
)

func TestHistoryFailStreakResting(t *testing.T) {
	h := History{}
	t0 := now0
	for i := 0; i < DeadAfterFails; i++ {
		if h.Resting("k", t0) {
			t.Fatalf("resting after %d fails", i)
		}
		h.Observe("k", false, t0)
	}
	if h["k"].FailStreak != DeadAfterFails || !h.Resting("k", t0.Add(DeadRecheck-time.Minute)) {
		t.Fatalf("want resting after %d fails: %+v", DeadAfterFails, h["k"])
	}
	if h.Resting("k", t0.Add(DeadRecheck)) {
		t.Error("re-check must be due after DeadRecheck")
	}
	h.Observe("k", true, t0.Add(DeadRecheck))
	if h["k"].FailStreak != 0 || h.Resting("k", t0.Add(DeadRecheck)) {
		t.Errorf("success must clear the fail streak: %+v", h["k"])
	}
	if h.Resting("unknown", t0) {
		t.Error("unknown key resting")
	}
}

func TestRUCheckedBonusAndMobile(t *testing.T) {
	cfg := mustParse(t, "vless://"+testUUID+"@h.com:443?security=reality&pbk=k&sni=www.apple.com")
	if RankScore(Signals{Cfg: cfg, RUChecked: true})-RankScore(Signals{Cfg: cfg}) != scoreRUChecked {
		t.Fatal("RU-checked bonus")
	}
	dir := t.TempDir()
	mk := func(key, host, port, q string) Candidate {
		return Candidate{Key: key, Host: host, Port: atoi(port), Security: "reality", Transport: "tcp", DelayMs: 100, ExitCC: "DE",
			URI: "vless://" + testUUID + "@" + host + ":" + port + "?security=reality&pbk=" + key + "&" + q}
	}
	plain := mk("a", "plain.com", "443", "sni=www.apple.com")      // score 2+1 = 3
	checked := mk("b", "checked.com", "8443", "sni=www.apple.com") // -2 (port) +1 (tcp) +3 (bonus) = 2 < 3
	checked.RUChecked = true
	wl := mk("c", "wl.com", "8443", "sni=www.apple.com")
	wl.RUChecked, wl.RUWhitelist = true, true
	odd := mk("d", "odd.com", "443", "sni=www.apple.com&type=grpc&serviceName=s") // 2-2 = 0
	odd.Transport = "grpc"
	checked443 := mk("e", "checked443.com", "443", "sni=www.apple.com") // 3 + 3 = 6
	checked443.RUChecked = true
	if err := writeJSONL(AlivePath(dir), []Candidate{odd, plain, checked, wl, checked443}); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	if _, err := Publish(dir, PublishOptions{OutDir: out, MaxPerFile: 500, PerCountry: 40, PerCountryReality: 60, MinTotal: 1, PerHost: 2, PerSNI: 50, SourcesUsed: 1}, now0); err != nil {
		t.Fatal(err)
	}
	read := func(f string) []string {
		b, err := os.ReadFile(filepath.Join(out, f))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	}
	vl := read("vless.txt")
	order := ""
	for _, l := range vl {
		order += strings.SplitN(strings.SplitN(l, "@", 2)[1], ".", 2)[0] + " "
	}
	// checked443 (6) > plain (3) > checked, wl (2; tie broken by key) > odd (0)
	if order != "checked443 plain checked wl odd " {
		t.Errorf("rank order: %q", order)
	}
	mb := read("mobile.txt")
	if len(mb) != 1 || !strings.Contains(mb[0], "@wl.com:8443") {
		t.Errorf("mobile.txt should hold only the RU-checked whitelist entry (any port/SNI): %v", mb)
	}
}

// Collect: mirror fallback, provenance OR-ed across sources, source backoff, dead-config skip.
func TestCollectMirrorsProvenanceBackoffResting(t *testing.T) {
	line := func(n string) string {
		return "vless://" + testUUID + "@1.2.3." + n + ":443?security=reality&pbk=k&sni=s.com\n"
	}
	var mu sync.Mutex
	hits := map[string]int{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/mirror.txt":
			_, _ = w.Write([]byte(line("1") + line("2")))
		case "/plain.txt":
			_, _ = w.Write([]byte(line("2") + line("3") + line("4")))
		default: // /primary.txt, /down.txt
			http.Error(w, "boom", http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	reg := t.TempDir()
	pinned := srv.URL + "/primary.txt ru-checked whitelist mirror=" + srv.URL + "/mirror.txt\n" +
		srv.URL + "/plain.txt\n" + srv.URL + "/down.txt\n"
	if err := os.WriteFile(filepath.Join(reg, "pinned.txt"), []byte(pinned), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.MkdirAll(StateDir(dir), 0o755); err != nil {
		t.Fatal(err)
	}
	// down.txt failed 3 times, last 1 h ago → backing off for 6 h, must not be fetched.
	state := `[{"url":"` + srv.URL + `/down.txt","last_fetch":"` + now0.Add(-time.Hour).Format(time.RFC3339) + `","fail_streak":3}]`
	if err := os.WriteFile(SourcesStatePath(dir), []byte(state), 0o644); err != nil {
		t.Fatal(err)
	}
	// 1.2.3.1 (RU-checked) and 1.2.3.3 (plain) are known-dead and resting; 1.2.3.4 is due a re-check.
	h := History{}
	key := func(n string) string { return testUUID + "@1.2.3." + n + ":443|tcp|reality|s.com|k|" }
	for i := 0; i < DeadAfterFails; i++ {
		h.Observe(key("1"), false, now0.Add(-time.Hour))
		h.Observe(key("3"), false, now0.Add(-time.Hour))
		h.Observe(key("4"), false, now0.Add(-DeadRecheck))
	}
	if err := h.Save(HistoryPath(dir)); err != nil {
		t.Fatal(err)
	}

	fc := fetch.New()
	fc.HTTP = srv.Client()
	fc.Retries = 0
	res, err := Collect(context.Background(), dir, CollectOptions{RegistryDir: reg, Fetcher: fc, Commits: &fakeCommits{}, FreshnessCalls: 5}, now0)
	if err != nil {
		t.Fatal(err)
	}
	if hits["/down.txt"] != 0 || hits["/primary.txt"] != 1 || hits["/mirror.txt"] != 1 {
		t.Errorf("hits: %v", hits)
	}
	if res.Unique != 4 || res.Resting != 1 {
		t.Errorf("unique=%d resting=%d, want 4 and 1", res.Unique, res.Resting)
	}
	cands, err := readJSONL(CandidatesPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Candidate{}
	for _, c := range cands {
		got[c.Host] = c
	}
	if _, ok := got["1.2.3.3"]; ok || len(got) != 3 {
		t.Errorf("resting plain config must be skipped: %v", got)
	}
	if c := got["1.2.3.1"]; !c.RUChecked || !c.RUWhitelist {
		t.Errorf("RU-checked config must be kept even when resting: %+v", c)
	}
	if c := got["1.2.3.2"]; !c.RUChecked || !c.RUWhitelist || len(c.Sources) != 2 {
		t.Errorf("provenance must be OR-ed over sources: %+v", c)
	}
	if c := got["1.2.3.4"]; c.RUChecked || c.RUWhitelist {
		t.Errorf("plain-only config tagged: %+v", c)
	}
	reasons := map[string]string{}
	for _, e := range readExcluded(dir) {
		reasons[e.URL[strings.LastIndex(e.URL, "/")+1:]] = e.Reason
	}
	if !strings.HasPrefix(reasons["down.txt"], "failed 3 fetches in a row") || reasons["primary.txt"] != "" {
		t.Errorf("reasons: %v", reasons)
	}
	r, err := registry.Load(reg, SourcesStatePath(dir), now0)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range r.Sources {
		if strings.HasSuffix(s.URL, "primary.txt") && (s.FailStreak != 0 || s.MirrorUsed != srv.URL+"/mirror.txt" || s.YieldValid != 2) {
			t.Errorf("mirror-served source should count as OK: %+v", s)
		}
		if strings.HasSuffix(s.URL, "down.txt") && (s.FailStreak != 3 || !s.LastFetch.Equal(now0.Add(-time.Hour))) {
			t.Errorf("backed-off source must be left untouched: %+v", s)
		}
	}
}
