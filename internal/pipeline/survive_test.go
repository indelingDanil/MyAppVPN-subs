package pipeline

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/indelingDanil/MyAppVPN-subs/internal/vless"
)

const testUUID = "4cb9157c-cd6f-451f-b786-1c92edec32cb"

func score(t *testing.T, uri string) int {
	t.Helper()
	c, err := vless.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	return Survivability(c)
}

func TestSurvivability(t *testing.T) {
	base := "vless://" + testUUID + "@h.com:"
	cases := []struct {
		uri  string
		want int
	}{
		{base + "443?security=reality&pbk=k&sni=www.apple.com", 3},    // 443 + tcp
		{base + "443?security=reality&pbk=k&sni=music.yandex.ru", 6},  // + RU SNI
		{base + "8443?security=reality&pbk=k&sni=www.apple.com", -1},  // odd port
		{base + "443?security=reality&pbk=k&sni=fuck.rkn", 0},         // junk SNI
		{base + "443?security=tls&type=grpc&sni=a.com", 0},            // grpc
		{base + "443?security=tls&type=ws&sni=a.com&path=%2F", 3},     // ws+tls+443 ok
		{base + "8080?security=tls&type=ws&sni=a.com&path=%2F", -2},   // ws on an odd port
		{base + "443?security=reality&pbk=k&type=xhttp&sni=ya.ru", 6}, // xhttp + ya.ru
		{base + "443?security=reality&pbk=k&sni=notyandex.ru", 3},     // not a subdomain
	}
	for _, c := range cases {
		if got := score(t, c.uri); got != c.want {
			t.Errorf("%s: score %d want %d", c.uri, got, c.want)
		}
	}
}

func TestSNIHelpers(t *testing.T) {
	for sni, want := range map[string]bool{"yandex.ru": true, "A.B.Yandex.RU.": true, "xyandex.ru": false, "": false, "vk.com.evil.io": false} {
		if SNIInList(sni, RUWhitelistSNI) != want {
			t.Errorf("SNIInList(%q) != %v", sni, want)
		}
	}
	for sni, want := range map[string]bool{"fuck.rkn": true, "rkn.example.com": true, "a.local": true, "www.apple.com": false, "1.2.3.4": false, "": false} {
		if JunkSNI(sni) != want {
			t.Errorf("JunkSNI(%q) != %v", sni, want)
		}
	}
}

func TestRankScoreBeforeStreak(t *testing.T) {
	items := []ranked{
		{Candidate: Candidate{Key: "r-junk-stable", Security: "reality", DelayMs: 10}, Streak: 99, Score: 0},
		{Candidate: Candidate{Key: "tls-good", Security: "tls", DelayMs: 900}, Streak: 0, Score: 6},
		{Candidate: Candidate{Key: "r-good", Security: "reality", DelayMs: 900}, Streak: 0, Score: 6},
		{Candidate: Candidate{Key: "r-mid", Security: "reality", DelayMs: 10}, Streak: 5, Score: 3},
	}
	Rank(items)
	var got []string
	for _, it := range items {
		got = append(got, it.Key)
	}
	if want := "r-good tls-good r-mid r-junk-stable"; strings.Join(got, " ") != want {
		t.Fatalf("got %s want %s", strings.Join(got, " "), want)
	}
}

func rk(key, host, sni string, sec string) ranked {
	return ranked{Candidate: Candidate{Key: key, Host: host, Security: sec, Port: 443}, CC: "DE", SNI: sni}
}

func TestPickPerHostAndFallThrough(t *testing.T) {
	var items []ranked
	for i := 0; i < 5; i++ {
		items = append(items, rk("a"+strconv.Itoa(i), "same.com", "x.com", "tls"))
	}
	items = append(items, rk("b", "other.com", "x.com", "tls"))
	got := pick(items, caps{perHost: 2}, nil)
	if len(got) != 3 || got[2].Key != "b" {
		t.Fatalf("got %d entries: %+v", len(got), got)
	}
	// an explicit IP wins over the host name
	a, b := rk("p", "h1", "x", "tls"), rk("q", "h2", "x", "tls")
	a.IP, b.IP = "1.1.1.1", "1.1.1.1"
	if len(pick([]ranked{a, b}, caps{perHost: 1}, nil)) != 1 {
		t.Error("same IP, different host names must count as one server")
	}
}

func TestPickPerSNIRelax(t *testing.T) {
	var items []ranked
	for i := 0; i < 10; i++ {
		items = append(items, rk("r"+strconv.Itoa(i), "h"+strconv.Itoa(i), "www.apple.com", "reality"))
	}
	items = append(items, rk("tls", "t", "www.apple.com", "tls")) // the SNI cap is REALITY-only
	if got := pick(items, caps{perSNI: 3}, nil); len(got) != 4 {
		t.Fatalf("capped: %d want 4", len(got))
	}
	// pickRelaxed always tops up to max (unlimited here), so the caps show in the order:
	// no relax keeps the capped four first, a relax gives plain rank order.
	if got := pickRelaxed(items, caps{perSNI: 3}, 4, nil); len(got) != 11 || got[3].Key != "tls" || got[4].Key != "r3" {
		t.Fatalf("no relax needed: %d, [3]=%s", len(got), got[3].Key)
	}
	if got := pickRelaxed(items, caps{perSNI: 3}, 8, nil); len(got) != 11 || got[3].Key != "r3" || got[10].Key != "tls" {
		t.Fatalf("relaxed: %d want 11 in rank order", len(got))
	}
}

func TestPublishDiversityAndMobile(t *testing.T) {
	dir := t.TempDir()
	var alive []Candidate
	add := func(i int, host, port, q, sec, cc string) {
		alive = append(alive, Candidate{
			Key: "k" + strconv.Itoa(i), Host: host, Port: atoi(port), Security: sec, Transport: "tcp", DelayMs: 100 + i, ExitCC: cc,
			URI: "vless://" + testUUID + "@" + host + ":" + port + "?" + q,
		})
	}
	n := 0
	// 6 reality entries on one host, SNI yandex (RU whitelist), exit DE
	for i := 0; i < 6; i++ {
		add(n, "dup.com", "443", "security=reality&pbk=k"+strconv.Itoa(n)+"&sni=music.yandex.ru&flow=xtls-rprx-vision", "reality", "DE")
		n++
	}
	// RU exit with a whitelist SNI (mobile only), and an RU exit with a plain SNI
	add(n, "ru1.com", "443", "security=reality&pbk=kr&sni=vk.com", "reality", "RU")
	n++
	add(n, "ru2.com", "443", "security=reality&pbk=kq&sni=www.apple.com", "reality", "RU")
	n++
	// junk SNI, and a whitelist SNI on an odd port
	add(n, "junk.com", "443", "security=reality&pbk=kj&sni=fuck.rkn", "reality", "NL")
	n++
	add(n, "odd.com", "8443", "security=reality&pbk=ko&sni=ya.ru", "reality", "NL")
	n++
	for i := 0; i < 30; i++ {
		add(n, "g"+strconv.Itoa(i)+".com", "443", "security=reality&pbk=g"+strconv.Itoa(n)+"&sni=www.cloudflare.com", "reality", "US")
		n++
	}
	if err := writeJSONL(AlivePath(dir), alive); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	opt := PublishOptions{OutDir: out, MaxPerFile: 500, PerCountry: 40, PerCountryReality: 60, MinTotal: 1, PerHost: 2, PerSNI: 5, SourcesUsed: 1}
	res, err := Publish(dir, opt, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(out, 500); err != nil {
		t.Fatal(err)
	}
	read := func(f string) []string {
		b, err := os.ReadFile(filepath.Join(out, f))
		if err != nil {
			t.Fatal(err)
		}
		return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	}
	count := func(ls []string, sub string) (c int) {
		for _, l := range ls {
			if strings.Contains(l, sub) {
				c++
			}
		}
		return
	}
	vl := read("vless.txt")
	// capped part: 2 dup.com + 5 cloudflare (SNI cap) + junk + odd port = 9; the top-up then
	// appends the 4 skipped dup.com and 25 cloudflare entries (file stays full).
	if len(vl) != 38 {
		t.Fatalf("vless.txt has %d lines, want 38 (top-up)", len(vl))
	}
	capped := vl[:9]
	if c := count(capped, "dup.com"); c != 2 {
		t.Errorf("dup.com in the capped part: %d want 2", c)
	}
	if c := count(capped, "sni=www.cloudflare.com"); c != 5 {
		t.Errorf("cloudflare SNI in the capped part: %d want 5 (cap)", c)
	}
	if c := count(vl[9:], "8443") + count(vl[9:], "fuck.rkn"); c != 0 || count(vl, "dup.com") != 6 {
		t.Errorf("top-up part should hold only over-cap entries: %v", vl[9:])
	}
	if strings.Contains(vl[0], "fuck.rkn") || !strings.Contains(vl[0], "yandex.ru") {
		t.Errorf("top entry should be a whitelist-SNI one: %s", vl[0])
	}
	// junk SNI and odd port stay (demoted, not dropped), after the good ones
	joined := strings.Join(vl, "\n")
	if !strings.Contains(joined, "fuck.rkn") || !strings.Contains(joined, "8443") {
		t.Error("demoted configs were dropped")
	}
	if !strings.Contains(capped[8], "8443") && !strings.Contains(capped[8], "fuck.rkn") {
		t.Errorf("demoted configs should end the capped part: %s", capped[8])
	}
	// mobile.txt: port 443 + whitelist SNI, RU included, at most 2 per host
	mb := read("mobile.txt")
	if res.Mobile != len(mb) || len(mb) != 3 { // 2x dup.com + ru1.com (vk.com)
		t.Fatalf("mobile.txt has %d lines (res %d), want 3", len(mb), res.Mobile)
	}
	if count(mb, "ru1.com") != 1 || count(mb, "ru2.com") != 0 || count(mb, "8443") != 0 || count(mb, "dup.com") != 2 {
		t.Errorf("unexpected mobile.txt content: %v", mb)
	}
	if !strings.Contains(strings.Join(mb, "\n"), "%20RU%20") {
		t.Error("mobile.txt should keep the RU exit")
	}
	if strings.Contains(joined, "%20RU%20") {
		t.Error("RU exit leaked into vless.txt")
	}
	if _, err := os.Stat(filepath.Join(out, "mobile.b64")); err != nil {
		t.Error("mobile.b64 missing")
	}
	// all.txt is uncapped; by-country is not subject to the diversity caps
	if res.All != len(alive) || count(read("all.txt"), "dup.com") != 6 {
		t.Errorf("all.txt should keep every server: %d", res.All)
	}
	if count(read("by-country/DE.txt"), "dup.com") != 6 {
		t.Error("by-country/DE.txt must not apply the per-host cap")
	}
	// relax pass: MinTotal above what the caps allow must not fail
	opt.MinTotal = 38
	if res, err = Publish(dir, opt, time.Now()); err != nil || res.Total != 38 {
		t.Errorf("relax pass: total=%d err=%v", res.Total, err)
	}
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

func testWhitelist(t *testing.T, cidrs, domains string) *Whitelist {
	t.Helper()
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, WhitelistCIDRFile), []byte(cidrs), 0o644)
	_ = os.WriteFile(filepath.Join(dir, WhitelistSNIFile), []byte(domains), 0o644)
	w, _ := LoadWhitelist(dir)
	return w
}

func TestSurvivabilityWL(t *testing.T) {
	w := testWhitelist(t, "", "st.example-cdn.ru\n")
	sc := func(uri string, hit bool) int {
		return SurvivabilityWL(mustParse(t, uri), w, hit)
	}
	base := "vless://" + testUUID + "@h.com:"
	if got := sc(base+"443?security=reality&pbk=k&sni=www.apple.com", true); got != 8 {
		t.Errorf("CIDR hit: %d want 8 (3 + 5)", got)
	}
	if got := sc(base+"443?security=reality&pbk=k&sni=a.st.example-cdn.ru", false); got != 6 {
		t.Errorf("dataset SNI: %d want 6", got)
	}
	if got := sc(base+"443?security=reality&pbk=k&sni=music.yandex.ru", true); got != 11 {
		t.Errorf("max: %d want 11", got)
	}
	// the CIDR hit outweighs the SNI bonus at equal port/transport
	if sc(base+"443?security=reality&pbk=k&sni=www.apple.com", true) <= sc(base+"443?security=reality&pbk=k&sni=ya.ru", false) {
		t.Error("CIDR hit must rank above a whitelist SNI")
	}
	if Survivability(mustParse(t, base+"443?security=reality&pbk=k&sni=a.st.example-cdn.ru")) != 3 {
		t.Error("Survivability (no data) must ignore dataset domains")
	}
}

func mustParse(t *testing.T, uri string) *vless.Config {
	t.Helper()
	c, err := vless.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPublishMobileCIDR(t *testing.T) {
	dir := t.TempDir()
	var alive []Candidate
	add := func(key, host, ip, port, sni, cc string, delay int) {
		alive = append(alive, Candidate{
			Key: key, Host: host, IP: ip, Port: atoi(port), Security: "reality", Transport: "tcp", DelayMs: delay, ExitCC: cc,
			URI: "vless://" + testUUID + "@" + host + ":" + port + "?security=reality&pbk=" + key + "&sni=" + sni,
		})
	}
	add("sni", "s.com", "8.8.8.8", "443", "music.yandex.ru", "DE", 10)      // built-in SNI only (score 6)
	add("cidr443", "c.com", "95.163.1.1", "443", "www.apple.com", "RU", 50) // CIDR hit via resolved IP (score 8)
	add("cidr8443", "95.163.2.2", "", "8443", "a1.com", "RU", 20)           // literal-IP CIDR hit, odd port (score 4)
	add("cidr8443b", "95.163.2.2", "", "8443", "a2.com", "RU", 30)          // same host
	add("cidr8443c", "95.163.2.2", "", "8443", "a3.com", "RU", 40)          // dropped by the per-host cap (2)
	add("none", "n.com", "9.9.9.9", "443", "www.apple.com", "DE", 5)        // neither
	add("dset", "d.com", "9.9.9.10", "443", "cdn.dataset.ru", "NL", 5)      // dataset SNI only (score 6)
	if err := writeJSONL(AlivePath(dir), alive); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	opt := PublishOptions{OutDir: out, MaxPerFile: 500, PerCountry: 40, PerCountryReality: 60, MinTotal: 1, PerHost: 2, PerSNI: 5, SourcesUsed: 1,
		Whitelist: testWhitelist(t, "95.163.0.0/16\n", "dataset.ru\n")}
	res, err := Publish(dir, opt, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := Check(out, 500); err != nil {
		t.Fatal(err)
	}
	if res.CIDRHit != 4 {
		t.Errorf("CIDRHit = %d want 4", res.CIDRHit)
	}
	b, _ := os.ReadFile(filepath.Join(out, "mobile.txt"))
	var got []string
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		k := l[strings.Index(l, "pbk=")+4:]
		got = append(got, k[:strings.IndexAny(k, "&#")])
	}
	// CIDR hits first (443 before the odd port by score, per-host cap 2), then SNI hits by rank
	if want := "cidr443 cidr8443 cidr8443b dset sni"; strings.Join(got, " ") != want || res.Mobile != 5 {
		t.Errorf("mobile.txt (%d): %s want %s", res.Mobile, strings.Join(got, " "), want)
	}
	// without data: SNI rule with the built-in list only
	opt.Whitelist = nil
	if res, err = Publish(dir, opt, time.Now()); err != nil || res.Mobile != 1 || res.CIDRHit != 0 {
		t.Errorf("no whitelist: mobile=%d cidr=%d err=%v", res.Mobile, res.CIDRHit, err)
	}
}
