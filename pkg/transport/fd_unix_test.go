//go:build !windows

package transport

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// shortSocketDir creates a short temporary directory under /tmp so Unix domain
// socket paths stay well within Darwin's 104-byte sun_path limit even when
// TMPDIR is a long /var/folders/... path and subtest names are long.
func shortSocketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "gvfd-*")
	if err != nil {
		return t.TempDir()
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

func dupFileFD(t *testing.T, f *os.File) int {
	t.Helper()
	fd, err := unix.FcntlInt(f.Fd(), unix.F_DUPFD_CLOEXEC, 0)
	require.NoError(t, err)
	return fd
}

func closedFD(t *testing.T) int {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	fd := dupFileFD(t, r)
	require.NoError(t, r.Close())
	require.NoError(t, w.Close())
	require.NoError(t, unix.Close(fd))
	return fd
}

func TestListenFDTCP(t *testing.T) {
	origLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer origLn.Close()

	origFile, err := origLn.(*net.TCPListener).File()
	require.NoError(t, err)
	fd := dupFileFD(t, origFile)
	require.NoError(t, origFile.Close())
	require.NoError(t, origLn.Close())

	ln, err := Listen(fmt.Sprintf("fd://%d", fd))
	require.NoError(t, err)
	defer ln.Close()

	// The passed-in FD should be closed after net.FileListener duplicates it.
	_, err = unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0) // #nosec G115 - fd is non-negative from F_DUPFD_CLOEXEC
	assert.ErrorIs(t, err, unix.EBADF)

	errCh := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			errCh <- acceptErr
			return
		}
		defer conn.Close()
		_, copyErr := io.Copy(conn, conn)
		errCh <- copyErr
	}()

	client, err := net.Dial("tcp", ln.Addr().String())
	require.NoError(t, err)
	defer client.Close()

	const payload = "hello tcp fd"
	_, err = client.Write([]byte(payload))
	require.NoError(t, err)
	require.NoError(t, client.(*net.TCPConn).CloseWrite())

	got, err := io.ReadAll(client)
	require.NoError(t, err)
	assert.Equal(t, payload, string(got))
	require.NoError(t, <-errCh)
}

func TestListenFDUnix(t *testing.T) {
	sockPath := filepath.Join(shortSocketDir(t), "test.sock")
	origLn, err := net.Listen("unix", sockPath)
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

	errCh := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			errCh <- acceptErr
			return
		}
		defer conn.Close()
		_, copyErr := io.Copy(conn, conn)
		errCh <- copyErr
	}()

	client, err := net.Dial("unix", sockPath)
	require.NoError(t, err)
	defer client.Close()

	const payload = "hello unix fd"
	_, err = client.Write([]byte(payload))
	require.NoError(t, err)
	require.NoError(t, client.(*net.UnixConn).CloseWrite())

	got, err := io.ReadAll(client)
	require.NoError(t, err)
	assert.Equal(t, payload, string(got))
	require.NoError(t, <-errCh)
}

func TestListenFDUnixStreamSocketpair(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	require.NoError(t, err)

	peerFile := os.NewFile(uintptr(fds[1]), "socketpair-stream-peer") // #nosec G115 - fd from Socketpair is non-negative
	require.NotNil(t, peerFile)
	defer peerFile.Close()

	ln, err := Listen(fmt.Sprintf("fd://%d", fds[0]))
	require.NoError(t, err)
	defer ln.Close()

	conn, err := ln.Accept()
	require.NoError(t, err)
	defer conn.Close()

	const req = "hello-stream-socketpair"
	const resp = "reply-stream-socketpair"

	_, err = peerFile.Write([]byte(req))
	require.NoError(t, err)

	buf := make([]byte, len(req))
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	assert.Equal(t, req, string(buf))

	_, err = conn.Write([]byte(resp))
	require.NoError(t, err)

	respBuf := make([]byte, len(resp))
	_, err = io.ReadFull(peerFile, respBuf)
	require.NoError(t, err)
	assert.Equal(t, resp, string(respBuf))

	// Closing peer delivers EOF to the accepted connection.
	require.NoError(t, peerFile.Close())
	_, err = conn.Read(buf)
	assert.ErrorIs(t, err, io.EOF)
}

func TestListenFDUnixStreamSocketpairAcceptAfterClose(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	require.NoError(t, err)
	defer unix.Close(fds[1])

	ln, err := Listen(fmt.Sprintf("fd://%d", fds[0]))
	require.NoError(t, err)
	require.NoError(t, ln.Close())

	conn, err := ln.Accept()
	assert.ErrorIs(t, err, net.ErrClosed)
	assert.Nil(t, conn)
}

func TestListenFDErrors(t *testing.T) {
	t.Run("closed fd", func(t *testing.T) {
		fd := closedFD(t)
		ln, err := Listen(fmt.Sprintf("fd://%d", fd))
		require.Error(t, err)
		assert.Nil(t, ln)
	})

	t.Run("non-socket fd (pipe)", func(t *testing.T) {
		r, w, err := os.Pipe()
		require.NoError(t, err)
		defer r.Close()
		defer w.Close()

		fd := dupFileFD(t, r)
		ln, err := Listen(fmt.Sprintf("fd://%d", fd))
		require.Error(t, err)
		assert.Nil(t, ln)
	})

	t.Run("udp socket fd", func(t *testing.T) {
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		defer pc.Close()

		f, err := pc.File()
		require.NoError(t, err)
		fd := dupFileFD(t, f)
		require.NoError(t, f.Close())

		ln, err := Listen(fmt.Sprintf("fd://%d", fd))
		require.Error(t, err)
		assert.Nil(t, ln)
	})

	t.Run("unixgram socket fd", func(t *testing.T) {
		sockPath := filepath.Join(shortSocketDir(t), "dgram.sock")
		uc, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sockPath, Net: "unixgram"})
		require.NoError(t, err)
		defer uc.Close()

		f, err := uc.File()
		require.NoError(t, err)
		fd := dupFileFD(t, f)
		require.NoError(t, f.Close())

		ln, err := Listen(fmt.Sprintf("fd://%d", fd))
		require.Error(t, err)
		assert.Nil(t, ln)
	})
}

const listenFDHelperEnv = "GVPROXY_TEST_LISTEN_FD_HELPER"

func TestListenFDSubprocess(t *testing.T) {
	if os.Getenv(listenFDHelperEnv) == "1" {
		ln, err := Listen("fd://3")
		if err != nil {
			t.Fatalf("child Listen(fd://3): %v", err)
		}
		defer ln.Close()

		conn, err := ln.Accept()
		if err != nil {
			t.Fatalf("child Accept: %v", err)
		}
		defer conn.Close()

		if _, err := io.Copy(conn, conn); err != nil {
			t.Fatalf("child Copy: %v", err)
		}
		return
	}

	origLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := origLn.Addr().String()

	lnFile, err := origLn.(*net.TCPListener).File()
	require.NoError(t, err)
	defer lnFile.Close()
	require.NoError(t, origLn.Close())

	exe, err := os.Executable()
	require.NoError(t, err)

	cmd := exec.Command(exe, "-test.run=^TestListenFDSubprocess$") // #nosec G204 - re-exec current test binary
	cmd.Env = append(os.Environ(), listenFDHelperEnv+"=1")
	cmd.ExtraFiles = []*os.File{lnFile}
	require.NoError(t, cmd.Start())

	client, err := net.Dial("tcp", addr)
	require.NoError(t, err)

	const payload = "inherited fd 3"
	_, err = client.Write([]byte(payload))
	require.NoError(t, err)
	require.NoError(t, client.(*net.TCPConn).CloseWrite())

	got, err := io.ReadAll(client)
	require.NoError(t, err)
	require.NoError(t, client.Close())
	assert.Equal(t, payload, string(got))

	require.NoError(t, cmd.Wait())
}

func TestListenUnixgramFDBound(t *testing.T) {
	dir := shortSocketDir(t)
	serverPath := filepath.Join(dir, "server.sock")
	clientPath := filepath.Join(dir, "client.sock")

	origConn, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: serverPath, Net: "unixgram"})
	require.NoError(t, err)
	defer os.Remove(serverPath)

	origFile, err := origConn.File()
	require.NoError(t, err)
	fd := dupFileFD(t, origFile)
	require.NoError(t, origFile.Close())
	require.NoError(t, origConn.Close())

	conn, err := ListenUnixgram(fmt.Sprintf("fd://%d", fd))
	require.NoError(t, err)
	defer conn.Close()

	client, err := net.DialUnix("unixgram",
		&net.UnixAddr{Name: clientPath, Net: "unixgram"},
		&net.UnixAddr{Name: serverPath, Net: "unixgram"},
	)
	require.NoError(t, err)
	defer client.Close()

	const req = "ping-from-vfkit"
	const resp = "pong-from-gvproxy"

	_, err = client.Write([]byte(req))
	require.NoError(t, err)

	vfkitConn, err := AcceptVfkit(conn)
	require.NoError(t, err)

	buf := make([]byte, 64)
	n, err := vfkitConn.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, req, string(buf[:n]))

	_, err = vfkitConn.Write([]byte(resp))
	require.NoError(t, err)

	n, err = client.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, resp, string(buf[:n]))
}

func TestListenUnixgramFDSocketpair(t *testing.T) {
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_DGRAM, 0)
	require.NoError(t, err)

	peerFile := os.NewFile(uintptr(fds[1]), "socketpair-peer") // #nosec G115 - fd from Socketpair is non-negative
	require.NotNil(t, peerFile)
	defer peerFile.Close()

	conn, err := ListenUnixgram(fmt.Sprintf("fd://%d", fds[0]))
	require.NoError(t, err)
	defer conn.Close()

	vfkitConn, err := AcceptVfkit(conn)
	require.NoError(t, err)

	const req = "socketpair-to-gvproxy"
	const resp = "socketpair-from-gvproxy"

	_, err = peerFile.Write([]byte(req))
	require.NoError(t, err)

	buf := make([]byte, 64)
	n, err := vfkitConn.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, req, string(buf[:n]))

	_, err = vfkitConn.Write([]byte(resp))
	require.NoError(t, err)

	n, err = peerFile.Read(buf)
	require.NoError(t, err)
	assert.Equal(t, resp, string(buf[:n]))
}

func TestListenUnixgramFDErrors(t *testing.T) {
	t.Run("invalid url", func(t *testing.T) {
		conn, err := ListenUnixgram("fd://abc")
		require.Error(t, err)
		assert.Nil(t, conn)
	})

	t.Run("closed fd", func(t *testing.T) {
		fd := closedFD(t)
		conn, err := ListenUnixgram(fmt.Sprintf("fd://%d", fd))
		require.Error(t, err)
		assert.Nil(t, conn)
	})

	t.Run("non-socket fd (pipe)", func(t *testing.T) {
		r, w, err := os.Pipe()
		require.NoError(t, err)
		defer r.Close()
		defer w.Close()

		fd := dupFileFD(t, r)
		conn, err := ListenUnixgram(fmt.Sprintf("fd://%d", fd))
		require.Error(t, err)
		assert.Nil(t, conn)
	})

	t.Run("udp socket fd", func(t *testing.T) {
		pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		defer pc.Close()

		f, err := pc.File()
		require.NoError(t, err)
		fd := dupFileFD(t, f)
		require.NoError(t, f.Close())

		conn, err := ListenUnixgram(fmt.Sprintf("fd://%d", fd))
		require.Error(t, err)
		assert.Nil(t, conn)
	})

	t.Run("unix stream socket fd", func(t *testing.T) {
		sockPath := filepath.Join(shortSocketDir(t), "stream.sock")
		ln, err := net.Listen("unix", sockPath)
		require.NoError(t, err)
		defer ln.Close()

		f, err := ln.(*net.UnixListener).File()
		require.NoError(t, err)
		fd := dupFileFD(t, f)
		require.NoError(t, f.Close())

		conn, err := ListenUnixgram(fmt.Sprintf("fd://%d", fd))
		require.Error(t, err)
		assert.Nil(t, conn)
	})
}
