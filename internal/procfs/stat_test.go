package procfs

import "testing"

func TestStartTime(t *testing.T) {
	// The layout of a real /proc/<pid>/stat; comm contains a space and a ")".
	line := []byte("4211 (my app) x) S 4189 4211 4211 0 -1 4194560 1186 0 0 0 3 1 0 0 20 0 1 0 1846331 2387968 220 18446744073709551615 1 1 0 0 0 0 0 4 0 0 0 0 17 3 0 0 0 0 0\n")
	got, err := StartTime(line)
	if err != nil {
		t.Fatal(err)
	}
	if got != 1846331 {
		t.Fatalf("StartTime = %d, want 1846331", got)
	}
	for _, bad := range []string{"", "1 (x", "1 (x) S 1 2"} {
		if _, err := StartTime([]byte(bad)); err == nil {
			t.Errorf("StartTime(%q): no error", bad)
		}
	}
}
