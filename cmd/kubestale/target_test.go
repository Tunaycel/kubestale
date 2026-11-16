package main

import (
	"strings"
	"testing"

	"github.com/Tunaycel/kubestale/internal/resolve"
)

func TestChoose(t *testing.T) {
	whole := resolve.Location{MountPath: "/etc/cfg", File: "app.yaml"}
	sub := resolve.Location{MountPath: "/etc/one/app.yaml", File: "app.yaml", SubPath: true}
	other := resolve.Location{MountPath: "/etc/cfg2", File: "app.yaml"}

	cases := []struct {
		name  string
		locs  []resolve.Location
		mount string
		want  resolve.Location
		err   string
	}{
		{"the whole mount beats a subPath", []resolve.Location{whole, sub}, "", whole, ""},
		{"only a subPath", []resolve.Location{sub}, "", sub, ""},
		{"--mount picks the subPath", []resolve.Location{whole, sub}, "/etc/one/app.yaml/", sub, ""},
		{"two whole mounts need --mount", []resolve.Location{whole, other}, "", resolve.Location{}, "pass --mount"},
		{"--mount elsewhere", []resolve.Location{whole}, "/etc/x", resolve.Location{}, "not mounted at /etc/x"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := choose(c.locs, c.mount)
			if c.err != "" {
				if err == nil || !strings.Contains(err.Error(), c.err) {
					t.Fatalf("err %v, want %q", err, c.err)
				}
				return
			}
			if err != nil || got != c.want {
				t.Fatalf("got %+v, %v; want %+v", got, err, c.want)
			}
		})
	}
}
