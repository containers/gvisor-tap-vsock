package transport

import (
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"

	mdlayhervsock "github.com/mdlayher/vsock"
	"golang.org/x/sys/unix"
)

const DefaultURL = "vsock://:1024"

func listenFD(parsed *url.URL) (net.Listener, error) {
	fd, err := parseFDURL(parsed, false)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(fd, parsed.String())
	if f == nil {
		return nil, fmt.Errorf("invalid file descriptor %d", fd)
	}
	defer f.Close()

	if domain, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_DOMAIN); err == nil && domain == unix.AF_VSOCK { // #nosec G115 - fd is validated to 31 bits
		return mdlayhervsock.FileListener(f)
	}
	return fileListener(f)
}

func listenURL(parsed *url.URL) (net.Listener, error) {
	switch parsed.Scheme {
	case "vsock":
		port, err := strconv.ParseUint(parsed.Port(), 10, 32)
		if err != nil {
			return nil, err
		}

		if parsed.Hostname() != "" {
			cid, err := strconv.ParseUint(parsed.Hostname(), 10, 32)
			if err != nil {
				return nil, err
			}
			return mdlayhervsock.ListenContextID(uint32(cid), uint32(port), nil)
		}

		return mdlayhervsock.Listen(uint32(port), nil)
	case "unixpacket":
		listener, err := net.Listen(parsed.Scheme, parsed.Path)
		if err != nil {
			return nil, err
		}
		if err := os.Chmod(parsed.Path, 0600); err != nil { // #nosec G703 - socket path from configured listen URL
			_ = listener.Close()
			return nil, err
		}
		return listener, nil
	case "fd":
		return listenFD(parsed)
	default:
		return defaultListenURL(parsed)
	}
}
