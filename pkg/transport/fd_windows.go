//go:build windows

package transport

import (
	"net"
	"os"
)

func connectedStreamListener(_ *os.File) (net.Listener, bool, error) {
	return nil, false, nil
}
