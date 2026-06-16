//go:build darwin

package e2eutils

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseVfkitVersion(t *testing.T) {
	for out, want := range map[string]string{
		"vfkit version: v0.6.1\n": "v0.6.1",
		"vfkit version: v0.10.0":  "v0.10.0",
		"vfkit version: 0.6.0":    "v0.6.0",
	} {
		got, err := parseVfkitVersion(out)
		require.NoError(t, err, out)
		require.Equal(t, want, got, out)
	}
	_, err := parseVfkitVersion("vfkit version: unknown")
	require.Error(t, err)
}

func TestVfkitVersionAtLeast(t *testing.T) {
	require.True(t, versionAtLeast("v0.10.0", "v0.6.0"))
	require.True(t, versionAtLeast("v0.6.0", "v0.6.0"))
	require.False(t, versionAtLeast("v0.5.9", "v0.6.0"))
}
