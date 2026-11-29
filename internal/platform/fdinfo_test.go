package platform

import "testing"

func TestFdinfoHoldsFlockWrite(t *testing.T) {
	head := "pos:\t0\nflags:\t02102001\nmnt_id:\t29\nino:\t123456\n"
	cases := []struct {
		name string
		in   string
		want bool
	}{
		{"multi-space flock write", head + "lock:\t1: FLOCK  ADVISORY  WRITE 4242 08:01:123456 0 EOF\n", true},
		{"single-space flock write", head + "lock: 1: FLOCK ADVISORY WRITE 1 08:01:123456 0 EOF\n", true},
		{"pid not compared", head + "lock:\t1: FLOCK  ADVISORY  WRITE 999999 08:01:123456 0 EOF\n", true},
		{"dev:ino not compared (overlayfs)", head + "lock:\t1: FLOCK  ADVISORY  WRITE 4242 00:2f:99 0 EOF\n", true},
		{"posix type rejected", head + "lock:\t1: POSIX  ADVISORY  WRITE 4242 08:01:123456 0 EOF\n", false},
		{"ofdlck type rejected", head + "lock:\t1: OFDLCK ADVISORY  WRITE -1 08:01:123456 0 EOF\n", false},
		{"read mode rejected", head + "lock:\t1: FLOCK  ADVISORY  READ  4242 08:01:123456 0 EOF\n", false},
		{"multiple lock lines one matches", head + "lock:\t1: POSIX  ADVISORY  WRITE 1 08:01:1 0 EOF\nlock:\t2: FLOCK  ADVISORY  WRITE 1 08:01:1 0 EOF\n", true},
		{"multiple lock lines none match", head + "lock:\t1: POSIX  ADVISORY  WRITE 1 08:01:1 0 EOF\nlock:\t2: FLOCK  ADVISORY  READ 1 08:01:1 0 EOF\n", false},
		{"no lock line", head, false},
		{"empty", "", false},
		{"non-lock line with tokens ignored", head + "note:\tFLOCK WRITE\n", false},
		{"substring is not a field", head + "lock:\t1: XFLOCK ADVISORY WRITEX 1 08:01:1 0 EOF\n", false},
	}
	for _, c := range cases {
		if got := FdinfoHoldsFlockWrite(c.in); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}
