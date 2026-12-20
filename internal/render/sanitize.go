package render

import "strings"

// Clean replaces control characters (C0, DEL, C1) so names taken from the
// kernel or cgroupfs (process comm, cgroup and container names) cannot inject
// terminal escape sequences into the operator's terminal.
func Clean(s string) string {
	clean := true
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			b.WriteByte('?')
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}
