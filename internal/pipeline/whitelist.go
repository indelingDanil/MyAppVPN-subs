package pipeline

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Russian mobile "whitelist" mode is default-deny by destination IP, so a server whose IP is
// inside an allowed network is the strongest survivability signal there is. The networks come
// from community datasets fetched by the workflow (see README, "Whitelist data"):
//
//	cidrwhitelist.txt  one CIDR per line (IPv4 today; IPv6 accepted)
//	ipwhitelist.txt    one IP per line (treated as /32 or /128)
//	whitelist.txt      one SNI domain per line (exact-or-subdomain match)
//
// Lines starting with '#' and blank lines are ignored (the mirror adds a comment header).
const (
	WhitelistCIDRFile = "cidrwhitelist.txt"
	WhitelistIPFile   = "ipwhitelist.txt"
	WhitelistSNIFile  = "whitelist.txt"
)

// Prefixes shorter than these are rejected as obviously wrong (a stray 0.0.0.0/0 would tag
// every server).
const (
	minBitsV4 = 8
	minBitsV6 = 16
)

type addrRange struct{ lo, hi netip.Addr }

// PrefixSet is an immutable IPv4/IPv6 prefix matcher: prefixes are flattened into sorted,
// merged, non-overlapping address ranges, and Contains is a binary search.
type PrefixSet struct {
	v4, v6 []addrRange
}

// NewPrefixSet builds a matcher from prefixes (IPv4-mapped IPv6 prefixes are unmapped).
func NewPrefixSet(ps []netip.Prefix) *PrefixSet {
	var v4, v6 []addrRange
	for _, p := range ps {
		if p = normPrefix(p); !p.IsValid() {
			continue
		}
		r := addrRange{p.Addr(), lastAddr(p)}
		if p.Addr().Is4() {
			v4 = append(v4, r)
		} else {
			v6 = append(v6, r)
		}
	}
	return &PrefixSet{v4: mergeRanges(v4), v6: mergeRanges(v6)}
}

// normPrefix unmaps IPv4-mapped IPv6 prefixes (::ffff:a.b.c.d/n → a.b.c.d/n-96) and masks.
// It returns an invalid prefix for unusable input.
func normPrefix(p netip.Prefix) netip.Prefix {
	if !p.IsValid() {
		return netip.Prefix{}
	}
	if p.Addr().Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}
		}
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked()
}

// lastAddr is the highest address of a masked prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

func mergeRanges(rs []addrRange) []addrRange {
	sort.Slice(rs, func(i, j int) bool { return rs[i].lo.Less(rs[j].lo) })
	var out []addrRange
	for _, r := range rs {
		if n := len(out); n > 0 {
			last := &out[n-1]
			// overlapping or adjacent (last.hi+1 == r.lo)
			if r.lo.Compare(last.hi) <= 0 || last.hi.Next() == r.lo {
				if last.hi.Less(r.hi) {
					last.hi = r.hi
				}
				continue
			}
		}
		out = append(out, r)
	}
	return out
}

// Contains reports whether a is inside one of the prefixes. Nil-safe.
func (s *PrefixSet) Contains(a netip.Addr) bool {
	if s == nil || !a.IsValid() {
		return false
	}
	a = a.Unmap()
	rs := s.v6
	if a.Is4() {
		rs = s.v4
	}
	// first range whose hi >= a
	i := sort.Search(len(rs), func(i int) bool { return !rs[i].hi.Less(a) })
	return i < len(rs) && !a.Less(rs[i].lo)
}

// Len is the number of merged ranges.
func (s *PrefixSet) Len() int {
	if s == nil {
		return 0
	}
	return len(s.v4) + len(s.v6)
}

// ParsePrefixes reads one CIDR or bare IP per line. Comments ('#'), blank lines, bad lines
// and too-short prefixes are skipped and counted in bad.
func ParsePrefixes(r io.Reader) (ps []netip.Prefix, bad int, err error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		var p netip.Prefix
		if strings.Contains(line, "/") {
			p, err = netip.ParsePrefix(line)
		} else {
			var a netip.Addr
			if a, err = netip.ParseAddr(line); err == nil {
				a = a.Unmap()
				p = netip.PrefixFrom(a, a.BitLen())
			}
		}
		if err == nil {
			p = normPrefix(p)
		}
		if err != nil || !p.IsValid() || (p.Addr().Is4() && p.Bits() < minBitsV4) || (p.Addr().Is6() && p.Bits() < minBitsV6) {
			bad++
			err = nil
			continue
		}
		ps = append(ps, p)
	}
	return ps, bad, sc.Err()
}

// domainSet matches a name that equals a member or is a subdomain of one.
type domainSet map[string]bool

func newDomainSet(ds []string) domainSet {
	s := domainSet{}
	for _, d := range ds {
		if d = normDomain(d); d != "" {
			s[d] = true
		}
	}
	return s
}

func normDomain(d string) string {
	d = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
	return strings.TrimPrefix(d, "*.")
}

func (s domainSet) has(name string) bool {
	name = normDomain(name)
	for name != "" {
		if s[name] {
			return true
		}
		i := strings.IndexByte(name, '.')
		if i < 0 {
			return false
		}
		name = name[i+1:]
	}
	return false
}

// Whitelist is the RU mobile whitelist data used for tagging: allowed networks and SNI
// domains. The hardcoded RUWhitelistSNI is always part of the SNI set, so a nil or empty
// Whitelist behaves exactly like the built-in list.
type Whitelist struct {
	Nets       *PrefixSet
	sni        domainSet
	CIDRs, IPs int // lines loaded from each file
	Domains    int // extra SNI domains loaded
}

// builtinSNI is RUWhitelistSNI as a set.
var builtinSNI = newDomainSet(RUWhitelistSNI)

// LoadWhitelist reads the dataset files from dir. Missing or unreadable files are skipped
// (the matching part just stays empty); it never fails the run. An empty dir returns nil.
func LoadWhitelist(dir string) (*Whitelist, []string) {
	if dir == "" {
		return nil, nil
	}
	var notes []string
	var ps []netip.Prefix
	w := &Whitelist{}
	for _, f := range []struct {
		name string
		n    *int
	}{{WhitelistCIDRFile, &w.CIDRs}, {WhitelistIPFile, &w.IPs}} {
		fh, err := os.Open(filepath.Join(dir, f.name))
		if err != nil {
			notes = append(notes, fmt.Sprintf("whitelist: %s skipped: %v", f.name, err))
			continue
		}
		p, bad, err := ParsePrefixes(fh)
		fh.Close()
		if err != nil {
			notes = append(notes, fmt.Sprintf("whitelist: %s skipped: %v", f.name, err))
			continue
		}
		*f.n = len(p)
		ps = append(ps, p...)
		notes = append(notes, fmt.Sprintf("whitelist: %s: %d entries (%d bad lines skipped)", f.name, len(p), bad))
	}
	w.Nets = NewPrefixSet(ps)
	w.sni = domainSet{}
	if b, err := os.ReadFile(filepath.Join(dir, WhitelistSNIFile)); err != nil {
		notes = append(notes, fmt.Sprintf("whitelist: %s skipped: %v", WhitelistSNIFile, err))
	} else {
		for _, l := range strings.Split(string(b), "\n") {
			l = normDomain(l)
			if l == "" || strings.HasPrefix(l, "#") || strings.ContainsAny(l, " /:") || !strings.Contains(l, ".") {
				continue
			}
			w.sni[l] = true
		}
		w.Domains = len(w.sni)
		notes = append(notes, fmt.Sprintf("whitelist: %s: %d domains (merged with %d built-in)", WhitelistSNIFile, w.Domains, len(builtinSNI)))
	}
	return w, notes
}

// HasIP reports whether ip (an address string, e.g. Candidate.IP or a literal host) is in a
// whitelisted network. Nil-safe.
func (w *Whitelist) HasIP(ip string) bool {
	if w == nil || ip == "" {
		return false
	}
	a, err := netip.ParseAddr(strings.Trim(ip, "[]"))
	if err != nil {
		return false
	}
	return w.Nets.Contains(a)
}

// HasSNI reports whether sni matches the built-in RUWhitelistSNI or the dataset domains
// (exact-or-subdomain). Nil-safe.
func (w *Whitelist) HasSNI(sni string) bool {
	if builtinSNI.has(sni) {
		return true
	}
	return w != nil && w.sni.has(sni)
}

// serverIP is the address to check against the whitelist: the IP the validator connected to,
// else the host when it is a literal IP. Empty when only a domain is known.
func serverIP(c Candidate) string {
	if c.IP != "" {
		return c.IP
	}
	if a, err := netip.ParseAddr(strings.Trim(c.Host, "[]")); err == nil {
		return a.String()
	}
	return ""
}
