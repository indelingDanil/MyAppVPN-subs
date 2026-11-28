package pipeline

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/indelingDanil/MyAppVPN-subs/internal/ruvantage"
)

// fakeChecker answers Blocked for port 81, OK otherwise, and records what it was asked.
type fakeChecker struct{ asked []string }

func (f *fakeChecker) Name() string { return "fake" }

func (f *fakeChecker) Check(_ context.Context, ts []ruvantage.Target) (map[string]ruvantage.Result, ruvantage.RunStats) {
	out := map[string]ruvantage.Result{}
	for _, t := range ts {
		f.asked = append(f.asked, t.Key())
		r := ruvantage.Result{Checked: time.Now().UTC(), OK: 2, Via: "fake"}
		if t.Port == 81 {
			r = ruvantage.Result{Checked: time.Now().UTC(), Fail: 2, Via: "fake"}
		}
		out[t.Key()] = r
	}
	return out, ruvantage.RunStats{Requested: len(ts), Checked: len(out)}
}

func TestRUBlockedBelowEveryUnblocked(t *testing.T) {
	best := Signals{Cfg: mustParse(t, "vless://"+testUUID+"@h.com:443?security=reality&pbk=k&type=xhttp&sni=ya.ru"),
		CIDR: true, RUChecked: true, Transfer: TransferOK, RU: ruvantage.Blocked}
	// Hetzner (burned), grpc, odd port, junk SNI, transfer fail, partly blocked.
	worst := Signals{Cfg: mustParse(t, "vless://"+testUUID+"@h.com:8443?security=tls&type=grpc&serviceName=s&sni=fuck.rkn"),
		ASN: 24940, Transfer: TransferFail, RU: ruvantage.Partial}
	if b, w := RankScore(best), RankScore(worst); b >= w {
		t.Fatalf("blocked best %d must rank below partial worst %d", b, w)
	}
	if got := RankScore(best) - scoreRUBlocked; got != scoreMax {
		t.Errorf("best unblocked = %d, want scoreMax %d", got, scoreMax)
	}
	base := Signals{Cfg: best.Cfg}
	for _, v := range []ruvantage.Verdict{ruvantage.OK, ruvantage.Unknown} {
		s := base
		s.RU = v
		if RankScore(s) != RankScore(base) {
			t.Fatal("a pass or no answer must not change the score")
		}
	}
}

func ruCand(i int, ip, port, sni, cc string) Candidate {
	return Candidate{
		Key: "k" + strconv.Itoa(i), Host: "h" + strconv.Itoa(i) + ".com", IP: ip, Port: atoi(port),
		Security: "reality", Transport: "tcp", DelayMs: 100 + i, ExitCC: cc,
		URI: "vless://" + testUUID + "@h" + strconv.Itoa(i) + ".com:" + port + "?security=reality&pbk=k" + strconv.Itoa(i) + "&sni=" + sni,
	}
}

func TestRUCheckTopUncached(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	alive := []Candidate{
		ruCand(0, "5.5.5.1", "443", "ya.ru", "DE"),         // best, cached below
		ruCand(1, "5.5.5.2", "443", "www.apple.com", "DE"), // 2nd → checked
		ruCand(2, "", "443", "ya.ru", "DE"),                // hostname only → never sent
		ruCand(3, "5.5.5.3", "443", "ya.ru", "RU"),         // RU exit, not in the main lists
		ruCand(4, "5.5.5.4", "81", "www.apple.com", "NL"),  // 3rd → checked, blocked
		ruCand(5, "5.5.5.5", "8443", "fuck.rkn", "NL"),     // over --max
	}
	if err := writeJSONL(AlivePath(dir), alive); err != nil {
		t.Fatal(err)
	}
	pre := ruvantage.Cache{"5.5.5.1:443": {Checked: now.Add(-time.Hour), OK: 2}}
	if err := pre.Save(RUCachePath(dir)); err != nil {
		t.Fatal(err)
	}
	f := &fakeChecker{}
	st, err := RUCheck(context.Background(), dir, RUCheckOptions{Max: 2, Checker: f}, now)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(f.asked, " "); got != "5.5.5.2:443 5.5.5.4:81" {
		t.Fatalf("asked %q", got)
	}
	if st.Cached != 1 || st.Due != 2 || st.Checked != 2 || st.Via != "fake" {
		t.Errorf("stats %+v", st)
	}
	c := ruvantage.Load(RUCachePath(dir))
	if len(c) != 3 || c["5.5.5.4:81"].Verdict() != ruvantage.Blocked {
		t.Errorf("cache %v", c)
	}
	if rs, ok := readRUStats(dir); !ok || rs.Due != 2 {
		t.Errorf("run stats %+v %v", rs, ok)
	}
	// next run: everything due is cached, the checker is not called
	f2 := &fakeChecker{}
	if st, _ := RUCheck(context.Background(), dir, RUCheckOptions{Max: 2, Checker: f2}, now); len(f2.asked) != 1 || st.Due != 1 {
		t.Errorf("second run asked %v (only 5.5.5.5:8443 left)", f2.asked)
	}
}

func TestPublishDemotesRUBlocked(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	var alive []Candidate
	alive = append(alive, ruCand(0, "6.6.6.6", "443", "ya.ru", "DE")) // top score, but blocked from RU
	for i := 1; i <= 10; i++ {
		alive = append(alive, ruCand(i, "7.7.7."+strconv.Itoa(i), "443", "www.apple.com", "US"))
	}
	if err := writeJSONL(AlivePath(dir), alive); err != nil {
		t.Fatal(err)
	}
	c := ruvantage.Cache{
		"6.6.6.6:443": {Checked: now.Add(-time.Hour), Fail: 2},
		"7.7.7.1:443": {Checked: now.Add(-time.Hour), OK: 2},
	}
	if err := c.Save(RUCachePath(dir)); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	if _, err := Publish(dir, PublishOptions{OutDir: out, MaxPerFile: 500, PerCountry: 40, PerCountryReality: 60, MinTotal: 1, SourcesUsed: 1}, now); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(out, "vless.txt"))
	ls := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(ls) != 11 || !strings.Contains(ls[len(ls)-1], "@h0.com") {
		t.Fatalf("blocked config should be demoted to the end, not dropped: %v", ls)
	}
	sm, _ := os.ReadFile(filepath.Join(out, "stats.md"))
	if !strings.Contains(string(sm), "| RU TCP check (alive) | blocked 1, partial 0, ok 1, unchecked 9; vless.txt blocked 1 |") {
		t.Errorf("stats.md:\n%s", sm)
	}
	meta, _ := os.ReadFile(filepath.Join(out, "meta.json"))
	if !strings.Contains(string(meta), `"alive_blocked": 1`) {
		t.Errorf("meta.json lacks ru_tcp counts:\n%s", meta)
	}
	if _, err := os.Stat(filepath.Join(out, "state", "ruvantage.json")); err != nil {
		t.Error("RU cache not carried to the output branch")
	}
	// without any RU data, stats.md has no RU row
	dir2 := t.TempDir()
	_ = writeJSONL(AlivePath(dir2), alive)
	_, _ = Publish(dir2, PublishOptions{OutDir: filepath.Join(dir2, "out"), MaxPerFile: 500, PerCountry: 40, PerCountryReality: 60, MinTotal: 1, SourcesUsed: 1}, now)
	if sm, _ := os.ReadFile(filepath.Join(dir2, "out", "stats.md")); strings.Contains(string(sm), "RU TCP") {
		t.Error("RU row shown without data")
	}
}
