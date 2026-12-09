package base

import "testing"

func TestNewUUID(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		u := NewUUID()
		if len(u) != 36 || u[8] != '-' || u[13] != '-' || u[18] != '-' || u[23] != '-' {
			t.Fatalf("malformed uuid: %q", u)
		}
		if u[14] != '4' {
			t.Fatalf("not v4: %q", u)
		}
		if seen[u] {
			t.Fatalf("uuid collision: %q", u)
		}
		seen[u] = true
	}
}
