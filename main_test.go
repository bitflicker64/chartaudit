package main

import (
	"bytes"
	"context"
	"testing"
)

// CI scripts depend on these codes, so pin them down.
func TestExitCodes(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"--offline", "testdata/chart"}, exitOK},
		{[]string{"testdata/chart", "--offline", "--fail-on", "unpinned"}, exitPolicy},
		{[]string{"--offline", "--fail-on", "unsigned", "testdata/chart"}, exitError},
		{[]string{"--offline", "--fail-on", "bogus", "testdata/chart"}, exitError},
		{[]string{"--offline", "testdata/nope"}, exitError},
		{[]string{}, exitError},
		{[]string{"--help"}, exitOK},
	} {
		var out, errOut bytes.Buffer
		if got := run(context.Background(), tc.args, &out, &errOut); got != tc.want {
			t.Errorf("%v: exit %d, want %d\n%s", tc.args, got, tc.want, errOut.String())
		}
	}
}
