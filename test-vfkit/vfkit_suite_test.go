//go:build darwin

package e2evfkit

import (
	"flag"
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
	ginkgo.RunSpecs(t, "gvisor-tap-vsock suite")
}

// Unix sockets and the EFI variable store are created in the helper's
// per-run directory, which is removed at the end of the suite, so that
// files left behind by an aborted run do not make the next test run fail.
const (
	servicesSock       = "gvproxy-vfkit-services.sock"
	vfkitSock          = "vfkit.sock"
	ignitionSock       = "ignition.sock"
	efiStore           = "efi-variable-store"
	sshPort            = 2223
	vfkitVersionNeeded = "v0.6.0"

	ignitionUser = "test"
	// #nosec "test" (for manual usage)
	ignitionPasswordHash = "$y$j9T$TqJWt3/mKJbH0sYi6B/LD1$QjVRuUgntjTHjAdAkqhkr4F73m.Be4jBXdAaKw98sPC" // notsecret
)

var (
	debugEnabled = flag.Bool("debug", false, "enable debugger")
	cmdDir       = "../cmd"
)

var helper = e2e_utils.NewSuiteHelper(e2e_utils.SuiteConfig{
	SockName:     "gvproxy-api-vfkit.sock",
	SSHPort:      sshPort,
	IgnitionUser: ignitionUser,
	PasswordHash: ignitionPasswordHash,
	KeyPrefix:    "id_test_vfkit",
	IgnPrefix:    "test",
	ArtifactType: "applehv",
	FormatType:   "raw.gz",
	ConfigureGvproxy: func(cmd *types.GvproxyCommand, runDir string) {
		cmd.AddVfkitSocket("unixgram://" + filepath.Join(runDir, vfkitSock))
		cmd.AddServiceEndpoint("unix://" + filepath.Join(runDir, servicesSock))
	},
	ModifyGvproxyCmd: func(cmd *exec.Cmd) *exec.Cmd {
		if !*debugEnabled {
			return cmd
		}
		gvproxyArgs := cmd.Args[1:]
		dlvArgs := []string{"debug", "--headless", "--listen=:2345", "--api-version=2", "--accept-multiclient", filepath.Join(cmdDir, "gvproxy"), "--"}
		dlvArgs = append(dlvArgs, gvproxyArgs...)
		return exec.Command("dlv", dlvArgs...) // #nosec G204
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
		// check if vfkit version is greater than v0.5 (ignition support is available starting from v0.6)
		gomega.Expect(e2e_utils.CheckVfkitVersion(vfkitVersionNeeded)).Should(gomega.Succeed())

		// check if ssh port is free
		gomega.Expect(e2e_utils.IsPortAvailable(sshPort)).Should(gomega.BeTrue())
	},
	ExtraGvproxySockets: []string{vfkitSock, servicesSock},
})

func init() {
	helper.InitFlags()
}

func scpToVM(src, dst string) error {
	return helper.SCP(src, dst)
}

func scpFromVM(src, dst string) error {
	return helper.SCPFromVM(src, dst)
}

var _ = ginkgo.BeforeSuite(func() {
	helper.SetupSuite()
})

var _ = ginkgo.AfterSuite(func() {
	helper.TeardownSuite()
})
