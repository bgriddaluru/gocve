package cmd

import (
	"runtime/debug"
	"testing"
)

func TestResolveVersion(t *testing.T) {
	installed := &debug.BuildInfo{Main: debug.Module{Version: "v0.1.5", Sum: "h1:example"}}
	local := &debug.BuildInfo{Main: debug.Module{Version: "v0.1.5+dirty"}}

	for _, tt := range []struct {
		name    string
		version string
		info    *debug.BuildInfo
		want    string
	}{
		{"Go install", "dev", installed, "0.1.5"},
		{"linker override", "0.1.6", installed, "0.1.6"},
		{"local checkout", "dev", local, "dev"},
		{"missing build info", "dev", nil, "dev"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := resolveVersion(tt.version, tt.info); got != tt.want {
				t.Errorf("resolveVersion() = %q, want %q", got, tt.want)
			}
		})
	}
}
