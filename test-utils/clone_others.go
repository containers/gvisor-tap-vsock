//go:build !darwin

package e2eutils

import (
	"fmt"
	"runtime"
)

func cloneImage(_, _ string) error {
	return fmt.Errorf("cloning VM images is not supported on %s", runtime.GOOS)
}
