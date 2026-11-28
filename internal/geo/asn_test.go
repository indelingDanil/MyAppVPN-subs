package geo

import (
	"os"
	"testing"
)

func TestASNNilDB(t *testing.T) {
	var d *DB
	if n, org := d.ASN("1.1.1.1"); n != 0 || org != "" {
		t.Errorf("nil DB: %d %q", n, org)
	}
}

// TestASNRealDB runs only with GEOLITE2_ASN=<path to GeoLite2-ASN.mmdb>.
func TestASNRealDB(t *testing.T) {
	p := os.Getenv("GEOLITE2_ASN")
	if p == "" {
		t.Skip("GEOLITE2_ASN not set")
	}
	d, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if n, org := d.ASN("1.1.1.1"); n != 13335 || org == "" {
		t.Errorf("1.1.1.1: %d %q, want 13335", n, org)
	}
	if n, _ := d.ASN("not-an-ip"); n != 0 {
		t.Errorf("non-IP: %d", n)
	}
}
