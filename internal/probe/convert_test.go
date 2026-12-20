package probe

import "testing"

func TestToAddrPort(t *testing.T) {
	v4 := latrcaAddr{Family: 2, Port: 9000}
	copy(v4.A[:], []byte{172, 18, 0, 3})
	if got := toAddrPort(v4).String(); got != "172.18.0.3:9000" {
		t.Fatalf("v4: %s", got)
	}
	v6 := latrcaAddr{Family: 10, Port: 443}
	v6.A[15] = 1
	if got := toAddrPort(v6).String(); got != "[::1]:443" {
		t.Fatalf("v6: %s", got)
	}
	if toAddrPort(latrcaAddr{}).IsValid() {
		t.Fatal("zero family should be invalid")
	}
}

func TestCstr(t *testing.T) {
	b := []int8{'p', 'y', 0, 'x'}
	if got := cstr(b); got != "py" {
		t.Fatalf("got %q", got)
	}
}
