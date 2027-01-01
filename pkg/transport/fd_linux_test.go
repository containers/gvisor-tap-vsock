//go:build linux

package transport

import (
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestListenFDUnixpacket(t *testing.T) {
	sockPath := filepath.Join(t.TempDir(), "bess.sock")
	origLn, err := net.Listen("unixpacket", sockPath)
	require.NoError(t, err)
	origLn.(*net.UnixListener).SetUnlinkOnClose(false)
	defer os.Remove(sockPath)

	origFile, err := origLn.(*net.UnixListener).File()
	require.NoError(t, err)
	fd := dupFileFD(t, origFile)
	require.NoError(t, origFile.Close())
	require.NoError(t, origLn.Close())

	ln, err := Listen(fmt.Sprintf("fd://%d", fd))
	require.NoError(t, err)
	defer ln.Close()

	assert.Equal(t, "unixpacket", ln.Addr().Network())

	errCh := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			errCh <- acceptErr
			return
		}
		defer conn.Close()

		buf := make([]byte, 64)
		n, readErr := conn.Read(buf)
		if readErr != nil {
			errCh <- readErr
			return
		}
		_, writeErr := conn.Write(buf[:n])
		errCh <- writeErr
	}()

	client, err := net.Dial("unixpacket", sockPath)
	require.NoError(t, err)
	defer client.Close()

	const payload = "hello unixpacket fd"
	_, err = client.Write([]byte(payload))
	require.NoError(t, err)

	buf := make([]byte, 64)
	n, err := client.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, payload, string(buf[:n]))
	require.NoError(t, <-errCh)
}

func TestDialFDSocketpair(t *testing.T) {
	cases := []struct {
		name     string
		path     string
		wantPath string
	}{
		{
			name:     "without path",
			path:     "",
			wantPath: "",
		},
		{
			name:     "with connect path",
			path:     "/connect",
			wantPath: "/connect",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
			require.NoError(t, err)

			peerFile := os.NewFile(uintptr(fds[1]), "dial-peer") // #nosec G115 - fd from Socketpair is non-negative
			require.NotNil(t, peerFile)
			defer peerFile.Close()

			conn, path, err := Dial(fmt.Sprintf("fd://%d%s", fds[0], tc.path))
			require.NoError(t, err)
			defer conn.Close()
			assert.Equal(t, tc.wantPath, path)

			const payload = "hello dial fd"
			_, err = conn.Write([]byte(payload))
			require.NoError(t, err)

			buf := make([]byte, len(payload))
			_, err = io.ReadFull(peerFile, buf)
			require.NoError(t, err)
			assert.Equal(t, payload, string(buf))

			const reply = "reply dial fd"
			_, err = peerFile.Write([]byte(reply))
			require.NoError(t, err)

			replyBuf := make([]byte, len(reply))
			_, err = io.ReadFull(conn, replyBuf)
			require.NoError(t, err)
			assert.Equal(t, reply, string(replyBuf))
		})
	}
}

func TestDialFDTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()

	errCh := make(chan error, 1)
	go func() {
		srv, acceptErr := ln.Accept()
		if acceptErr != nil {
			errCh <- acceptErr
			return
		}
		defer srv.Close()
		_, copyErr := io.Copy(srv, srv)
		errCh <- copyErr
	}()

	origClient, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	origFile, err := origClient.(*net.TCPConn).File()
	require.NoError(t, err)
	fd := dupFileFD(t, origFile)
	require.NoError(t, origFile.Close())
	require.NoError(t, origClient.Close())

	conn, path, err := Dial(fmt.Sprintf("fd://%d", fd))
	require.NoError(t, err)
	defer conn.Close()
	assert.Empty(t, path)

	const payload = "hello tcp dial fd"
	_, err = conn.Write([]byte(payload))
	require.NoError(t, err)
	require.NoError(t, conn.(*net.TCPConn).CloseWrite())

	got, err := io.ReadAll(conn)
	require.NoError(t, err)
	assert.Equal(t, payload, string(got))
	require.NoError(t, <-errCh)
}

func TestDialFDErrors(t *testing.T) {
	for _, endpoint := range []string{
		"fd://",
		"fd://-1",
		"fd://abc",
		"fd://3:80",
		"fd:///3",
	} {
		t.Run(endpoint, func(t *testing.T) {
			conn, path, err := Dial(endpoint)
			require.Error(t, err)
			assert.Nil(t, conn)
			assert.Empty(t, path)
		})
	}

	t.Run("closed fd", func(t *testing.T) {
		fd := closedFD(t)
		conn, path, err := Dial(fmt.Sprintf("fd://%d", fd))
		require.Error(t, err)
		assert.Nil(t, conn)
		assert.Empty(t, path)
	})

	t.Run("non-socket fd (pipe)", func(t *testing.T) {
		r, w, err := os.Pipe()
		require.NoError(t, err)
		defer r.Close()
		defer w.Close()

		fd := dupFileFD(t, r)
		conn, path, err := Dial(fmt.Sprintf("fd://%d", fd))
		require.Error(t, err)
		assert.Nil(t, conn)
		assert.Empty(t, path)
	})
}
