package pipeline

// ASN awareness (see ASNScore): on Russian networks whole hoster networks get blocked or hit
// by the TSPU "freeze" (a TLS connection to a datacenter IP stalls after ~16-20 KB), and a
// REALITY server on a random VPS that borrows a big foreign brand's SNI is a mismatch DPI can
// spot. Both only demote (never drop) a config. Sources: RU forum reports, 2025-2026.

// Hoster is an entry of BurnedHosters.
type Hoster struct {
	Name string
	High bool // true: repeatedly reported blocked/frozen; false: common suspect, fewer reports
}

// BurnedHosters maps an ASN to a hosting provider whose ranges are often blocked or throttled
// from Russia.
var BurnedHosters = map[uint]Hoster{
	// High confidence: named again and again in 2025-2026 reports.
	24940:  {"Hetzner", true},
	213230: {"Hetzner Cloud", true},
	212317: {"Hetzner (FI/US)", true},
	14061:  {"DigitalOcean", true},
	16276:  {"OVH", true},
	35540:  {"OVH (FR ISP)", true},
	20473:  {"Vultr (Choopa)", true},
	51167:  {"Contabo", true},
	40021:  {"Contabo (US)", true},
	141995: {"Contabo (Asia)", true},
	12876:  {"Scaleway", true},
	16509:  {"Amazon AWS", true},
	14618:  {"Amazon AWS (us-east)", true},
	// Lower confidence: common suspects, fewer or mixed reports.
	63949:  {"Linode / Akamai Cloud", false},
	31898:  {"Oracle Cloud", false},
	396982: {"Google Cloud", false},
	15169:  {"Google (incl. some GCP ranges)", false},
}

// akamai is the CDN that serves several brand sites (apple, microsoft, samsung), so a brand SNI
// on an Akamai edge IP is not a mismatch. Linode (63949, now Akamai Cloud) is a VPS, not edge.
var akamai = []uint{20940, 16625, 21342, 32787, 35994}

// BrandSNI is a big foreign brand whose name REALITY servers often borrow, with the ASNs that
// really serve it.
type BrandSNI struct {
	Domains []string // matched exact-or-subdomain (SNIInList)
	ASNs    []uint
}

// BrandSNIs: a config whose SNI is one of these brands but whose server is in none of the
// brand's ASNs gets scoreBrandMismatch.
var BrandSNIs = []BrandSNI{
	{[]string{"cloudflare.com"}, []uint{13335, 209242}},
	{[]string{"apple.com", "icloud.com"}, append([]uint{714, 6185}, akamai...)},
	{[]string{"microsoft.com", "bing.com", "live.com", "office.com", "msn.com"}, append([]uint{8075, 8068, 8069, 3598, 12076}, akamai...)},
	{[]string{"google.com", "gstatic.com", "googleapis.com", "youtube.com"}, []uint{15169, 396982, 36040, 19527, 43515}},
	{[]string{"yahoo.com"}, []uint{10310, 36646, 36647, 26101, 34010}},
	{[]string{"amazon.com"}, []uint{16509, 14618}},
	{[]string{"samsung.com"}, append([]uint{6619, 9644}, akamai...)}, // own ASNs: lower confidence, mostly served by Akamai
}

// ASN score weights (added to Survivability).
const (
	scoreBurnedHigh    = -2 // BurnedHosters, High
	scoreBurnedLow     = -1 // BurnedHosters, lower confidence
	scoreBrandMismatch = -1 // brand SNI on an ASN that is not the brand's
)

// ASNScore is the ASN part of the survivability score for a server in asn (0 = unknown) with
// server name sni: a burned hoster -2 (lower confidence -1), a big-brand SNI on a non-brand
// ASN -1. Unknown ASN scores 0.
func ASNScore(asn uint, sni string) int {
	if asn == 0 {
		return 0
	}
	s := 0
	if h, ok := BurnedHosters[asn]; ok {
		if h.High {
			s += scoreBurnedHigh
		} else {
			s += scoreBurnedLow
		}
	}
	if BrandMismatch(asn, sni) {
		s += scoreBrandMismatch
	}
	return s
}

// BrandMismatch reports whether sni belongs to a BrandSNIs brand while asn (known) is not one
// of the brand's networks.
func BrandMismatch(asn uint, sni string) bool {
	if asn == 0 {
		return false
	}
	for _, b := range BrandSNIs {
		if !SNIInList(sni, b.Domains) {
			continue
		}
		for _, a := range b.ASNs {
			if a == asn {
				return false
			}
		}
		return true
	}
	return false
}
