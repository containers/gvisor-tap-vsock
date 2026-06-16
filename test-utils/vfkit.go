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

// VfkitVersion returns the version of the vfkit executable, such as "v0.6.1".
func VfkitVersion() (string, error) {
	executable := VfkitExecutable()
	if executable == "" {
		return "", fmt.Errorf("vfkit executable not found")
	}
	out, err := exec.Command(executable, "-v").Output()
	if err != nil {
		return "", err
	}
	return parseVfkitVersion(string(out))
}

// CheckVfkitVersion returns an error if vfkit is older than minVersion, a
// semantic version such as "v0.6.0".
func CheckVfkitVersion(minVersion string) error {
	version, err := VfkitVersion()
	if err != nil {
		return err
	}
	if !versionAtLeast(version, minVersion) {
		return fmt.Errorf("vfkit %s is older than the required %s", version, minVersion)
	}
	return nil
}

// parseVfkitVersion extracts the semantic version from the output of
// "vfkit -v".
func parseVfkitVersion(out string) (string, error) {
	version := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(out), "vfkit version:"))
	if !strings.HasPrefix(version, "v") {
		version = "v" + version
	}
	if !semver.IsValid(version) {
		return "", fmt.Errorf("cannot parse vfkit version from %q", out)
	}
	return version, nil
}

// versionAtLeast compares semantic versions, so that v0.10.0 is newer than
// v0.6.0.
func versionAtLeast(version, minVersion string) bool {
	return semver.Compare(version, minVersion) >= 0
}

func VfkitExecutable() string {
	path, err := exec.LookPath("vfkit")
	if err == nil && path != "" {
		return path
	}
	return ""
}
