package e2eutils

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// xzFile writes content compressed with xz and returns its path.
func xzFile(t *testing.T, content []byte) string {
	t.Helper()
	if _, err := exec.LookPath("xz"); err != nil {
		t.Skip("xz is not installed")
	}
	path := filepath.Join(t.TempDir(), "image.raw")
	require.NoError(t, os.WriteFile(path, content, 0o600))
	require.NoError(t, exec.Command("xz", path).Run())
	return path + ".xz"
}

func TestDecompressXZ(t *testing.T) {
	content := bytes.Repeat([]byte("gvisor-tap-vsock "), 64*1024)
	var out bytes.Buffer
	require.NoError(t, decompressXZ(xzFile(t, content), &out))
	require.Equal(t, content, out.Bytes())
}

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

// A failed write of the output must fail the extraction, or a truncated
// image is cached as if it were complete.
func TestDecompressXZ_ReportsOutputErrors(t *testing.T) {
	writeErr := errors.New("disk full")
	src := xzFile(t, bytes.Repeat([]byte("x"), 1<<20))
	done := make(chan error, 1)
	go func() { done <- decompressXZ(src, failingWriter{err: writeErr}) }()
	select {
	case err := <-done:
		require.ErrorIs(t, err, writeErr)
	case <-time.After(10 * time.Second):
		t.Fatal("decompressXZ did not return after its output failed")
	}
}
