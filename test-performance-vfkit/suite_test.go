//go:build darwin

package e2e_performance_vfkit

import (
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/containers/gvisor-tap-vsock/pkg/types"
	e2e_utils "github.com/containers/gvisor-tap-vsock/test-utils"

	"github.com/onsi/ginkgo/v2"
	"github.com/onsi/gomega"
)

func TestSuite(t *testing.T) {
	gomega.RegisterFailHandler(ginkgo.Fail)
	ginkgo.RunSpecs(t, "gvisor-tap-vsock performance suite (vfkit)")
}

// Unix sockets and the EFI variable store are created in the helper's
// per-run directory, which is removed at the end of the suite.
const (
	vfkitSock          = "vfkit-perf.sock"
	ignitionSock       = "ignition-perf-vfkit.sock"
	efiStore           = "efi-variable-store"
	sshPort            = 2224
	vfkitVersionNeeded = "v0.6.0"

	ignitionUser = "test"
	// #nosec "test" (for manual usage)
	ignitionPasswordHash = "$y$j9T$TqJWt3/mKJbH0sYi6B/LD1$QjVRuUgntjTHjAdAkqhkr4F73m.Be4jBXdAaKw98sPC" // notsecret
)

var helper = e2e_utils.NewSuiteHelper(e2e_utils.SuiteConfig{
	SockName:            "gvproxy-api-perf-vfkit.sock",
	SSHPort:             sshPort,
	IgnitionUser:        ignitionUser,
	PasswordHash:        ignitionPasswordHash,
	KeyPrefix:           "id_test_perf_vfkit",
	IgnPrefix:           "test-perf-vfkit",
	ArtifactType:        "applehv",
	FormatType:          "raw.gz",
	DeployTestCompanion: true,
	ConfigureGvproxy: func(cmd *types.GvproxyCommand, runDir string) {
		cmd.AddVfkitSocket("unixgram://" + filepath.Join(runDir, vfkitSock))
	},
	SetupVM: func(imagePath, ignFile, runDir string) (*exec.Cmd, error) {
		return e2e_utils.VfkitCmd(e2e_utils.VfkitVMConfig{
			DiskImage:    imagePath,
			EFIStore:     filepath.Join(runDir, efiStore),
			VfkitSock:    filepath.Join(runDir, vfkitSock),
			IgnFile:      ignFile,
			IgnitionSock: filepath.Join(runDir, ignitionSock),
		})
	},
	PreSetup: func() {
		gomega.Expect(e2e_utils.CheckVfkitVersion(vfkitVersionNeeded)).Should(gomega.Succeed())

		gomega.Expect(e2e_utils.IsPortAvailable(sshPort)).Should(gomega.BeTrue())
	},
	ExtraGvproxySockets: []string{vfkitSock},
})

func init() {
	helper.InitFlags()
}

var _ = ginkgo.BeforeSuite(func() {
	helper.SetupSuite()
})

var _ = ginkgo.AfterSuite(func() {
	helper.TeardownSuite()
})

var _ = helper.ReportAfterSuite()
