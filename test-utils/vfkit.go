//go:build darwin

package e2eutils

import (
	"fmt"
	"os/exec"
	"strings"

	vfkit "github.com/crc-org/vfkit/pkg/config"
	"golang.org/x/mod/semver"
)

type VfkitVMConfig struct {
	DiskImage    string
	EFIStore     string
	VfkitSock    string
	IgnFile      string
	IgnitionSock string
}

func VfkitCmd(cfg VfkitVMConfig) (*exec.Cmd, error) {
	bootloader := vfkit.NewEFIBootloader(cfg.EFIStore, true)
	vm := vfkit.NewVirtualMachine(2, 2048, bootloader)
	disk, err := vfkit.VirtioBlkNew(cfg.DiskImage)
	if err != nil {
		return nil, err
	}
	if err = vm.AddDevice(disk); err != nil {
		return nil, err
	}
	net, err := vfkit.VirtioNetNew("5a:94:ef:e4:0c:ee")
	if err != nil {
		return nil, err
	}
	net.SetUnixSocketPath(cfg.VfkitSock)
	if err = vm.AddDevice(net); err != nil {
		return nil, err
	}
	ignition, err := vfkit.IgnitionNew(cfg.IgnFile, cfg.IgnitionSock)
	if err != nil {
		return nil, err
	}
	vm.Ignition = ignition
	return vm.Cmd(VfkitExecutable())
}

// VfkitVersion returns the version of the vfkit executable as a semantic
// version string, such as "v0.6.4".
func VfkitVersion() (string, error) {
	executable := VfkitExecutable()
	if executable == "" {
		return "", fmt.Errorf("vfkit executable not found")
	}
	out, err := exec.Command(executable, "-v").Output()
	if err != nil {
		return "", err
	}
	version := strings.TrimSpace(strings.TrimPrefix(string(out), "vfkit version:"))
	if !semver.IsValid(version) {
		return "", fmt.Errorf("unexpected vfkit version: %q", version)
	}
	return version, nil
}

// CheckVfkitVersion returns an error if vfkit is not found or is older than
// minVersion, which is a semantic version string such as "v0.6.0".
func CheckVfkitVersion(minVersion string) error {
	version, err := VfkitVersion()
	if err != nil {
		return err
	}
	if semver.Compare(version, minVersion) < 0 {
		return fmt.Errorf("vfkit %s is too old, %s or newer is needed", version, minVersion)
	}
	return nil
}

func VfkitExecutable() string {
	path, err := exec.LookPath("vfkit")
	if err == nil && path != "" {
		return path
	}
	return ""
}
