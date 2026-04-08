package e2eutils

import (
	"context"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	gvproxyclient "github.com/containers/gvisor-tap-vsock/pkg/client"
	"github.com/containers/gvisor-tap-vsock/pkg/types"
	e2e "github.com/containers/gvisor-tap-vsock/test"

	"github.com/onsi/ginkgo/v2"
	"github.com/onsi/gomega"
	log "github.com/sirupsen/logrus"
)

type SuiteConfig struct {
	// Sock is the file name of the gvproxy API socket, created in RunDir.
	Sock         string
	SSHPort      int
	IgnitionUser string
	PasswordHash string
	KeyPrefix    string
	IgnPrefix    string
	ArtifactType string
	FormatType   string
	// WritableImage must be set when the VM writes to its disk image. The VM
	// is then booted from a copy-on-write clone of the cached image, so that
	// the cached image stays unmodified and can be reused by the next run.
	WritableImage bool

	DeployTestCompanion bool

	// ConfigureGvproxy and SetupVM are given the suite run directory,
	// in which unix sockets and other per-run files should be created.
	ConfigureGvproxy func(cmd *types.GvproxyCommand, runDir string)
	ModifyGvproxyCmd func(cmd *exec.Cmd) *exec.Cmd
	SetupVM          func(imagePath, ignFile, runDir string) (*exec.Cmd, error)
	PreSetup         func()
	PostTeardown     func()
	// ExtraGvproxySockets are file names, in RunDir, of additional sockets
	// that gvproxy must create before the VM is started.
	ExtraGvproxySockets []string
}

type SuiteHelper struct {
	Cfg    SuiteConfig
	TmpDir string
	BinDir string
	// RunDir is a temporary directory, unique to each run and removed at
	// the end of the suite, holding unix sockets and other per-run files
	// so that leftovers from an aborted run do not make the next one fail.
	// It is only set once SetupSuite has run.
	RunDir         string
	Host           *exec.Cmd
	Client         *exec.Cmd
	PrivateKeyFile string
	PublicKeyFile  string
	IgnFile        string
	// clonedImage is the per-run clone of the cached image when
	// Cfg.WritableImage is set.
	clonedImage string
}

func NewSuiteHelper(cfg SuiteConfig) *SuiteHelper {
	return &SuiteHelper{Cfg: cfg}
}

func (h *SuiteHelper) InitFlags() {
	flag.StringVar(&h.TmpDir, "tmpDir", "../tmp", "temporary working directory")
	flag.StringVar(&h.BinDir, "bin", "../bin", "directory with compiled binaries")
}

func (h *SuiteHelper) deriveFilePaths() {
	h.PrivateKeyFile = filepath.Join(h.TmpDir, h.Cfg.KeyPrefix)
	h.PublicKeyFile = h.PrivateKeyFile + ".pub"
	h.IgnFile = filepath.Join(h.TmpDir, h.Cfg.IgnPrefix+".ign")
}

// RunPath returns the path of the file name in RunDir.
func (h *SuiteHelper) RunPath(name string) string {
	return filepath.Join(h.RunDir, name)
}

// Sock returns the path of the gvproxy API socket. It is only valid once
// SetupSuite has run.
func (h *SuiteHelper) Sock() string {
	return h.RunPath(h.Cfg.Sock)
}

func (h *SuiteHelper) gvproxyCmd() *exec.Cmd {
	cmd := types.NewGvproxyCommand()
	cmd.AddEndpoint(fmt.Sprintf("unix://%s", h.Sock()))
	cmd.SSHPort = h.Cfg.SSHPort
	h.Cfg.ConfigureGvproxy(&cmd, h.RunDir)
	return cmd.Cmd(filepath.Join(h.BinDir, "gvproxy"))
}

func (h *SuiteHelper) SetupSuite() {
	h.deriveFilePaths()
	h.RunDir = ginkgo.GinkgoT().TempDir()

	if h.Cfg.PreSetup != nil {
		h.Cfg.PreSetup()
	}

	gomega.Expect(os.MkdirAll(filepath.Join(h.TmpDir, "disks"), os.ModePerm)).Should(gomega.Succeed())

	downloader, err := NewFcosDownloader(filepath.Join(h.TmpDir, "disks"))
	gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
	image, err := downloader.DownloadImage(h.Cfg.ArtifactType, h.Cfg.FormatType)
	gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
	if h.Cfg.WritableImage {
		// the clone must be on the same volume as the cached image, so it
		// is created in TmpDir rather than in RunDir
		h.clonedImage = filepath.Join(h.TmpDir, h.Cfg.IgnPrefix+"-disk"+filepath.Ext(image))
		_ = os.Remove(h.clonedImage)
		gomega.Expect(cloneImage(image, h.clonedImage)).Should(gomega.Succeed())
		image = h.clonedImage
	}

	publicKey, err := CreateSSHKeys(h.PublicKeyFile, h.PrivateKeyFile)
	gomega.Expect(err).ShouldNot(gomega.HaveOccurred())

	err = CreateIgnition(h.IgnFile, publicKey, h.Cfg.IgnitionUser, h.Cfg.PasswordHash)
	gomega.Expect(err).ShouldNot(gomega.HaveOccurred())

	h.Host = h.gvproxyCmd()
	if h.Cfg.ModifyGvproxyCmd != nil {
		h.Host = h.Cfg.ModifyGvproxyCmd(h.Host)
	}
	// set after ModifyGvproxyCmd, which may return a new command (e.g. dlv)
	h.Host.Stderr = os.Stderr
	h.Host.Stdout = os.Stdout
	gomega.Expect(h.Host.Start()).Should(gomega.Succeed())

	waitSockets := []string{h.Sock()}
	for _, name := range h.Cfg.ExtraGvproxySockets {
		waitSockets = append(waitSockets, h.RunPath(name))
	}
	err = WaitGvproxy(h.Host, waitSockets...)
	gomega.Expect(err).ShouldNot(gomega.HaveOccurred())

	h.Client, err = h.Cfg.SetupVM(image, h.IgnFile, h.RunDir)
	gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
	h.Client.Stderr = os.Stderr
	h.Client.Stdout = os.Stdout
	gomega.Expect(h.Client.Start()).Should(gomega.Succeed())
	err = WaitSSH(h.Client, h.SSHExec)
	gomega.Expect(err).ShouldNot(gomega.HaveOccurred())

	if h.Cfg.DeployTestCompanion {
		err = h.SCPToVM(filepath.Join(h.BinDir, "test-companion"), "/tmp/test-companion")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())

		cmd := h.SSHCommand("sudo /tmp/test-companion")
		cmd.Stdout = ginkgo.GinkgoWriter
		cmd.Stderr = ginkgo.GinkgoWriter
		gomega.Expect(cmd.Start()).ShouldNot(gomega.HaveOccurred())
		// The perf tests only use the companion's HTTP server.
		_, err = h.SSHExec(`timeout 30 sh -c 'until ss -Htln "sport = :8080" | grep -q .; do sleep 0.2; done'`)
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred(), "test-companion is not listening on :8080")
	}
}

func (h *SuiteHelper) TeardownSuite() {
	// Process is nil when Start failed
	if h.Host != nil && h.Host.Process != nil {
		if err := h.Host.Process.Kill(); err != nil {
			log.Error(err)
		}
	}
	if h.Client != nil && h.Client.Process != nil {
		if err := h.Client.Process.Kill(); err != nil {
			log.Error(err)
		}
	}
	if h.clonedImage != "" {
		_ = os.Remove(h.clonedImage)
	}
	if h.Cfg.PostTeardown != nil {
		h.Cfg.PostTeardown()
	}
}

func (h *SuiteHelper) SSHExec(cmd ...string) ([]byte, error) {
	out, err := h.SSHCommand(cmd...).Output()
	if err != nil {
		// Convert ExitError with byte array stderr to readable error
		if exitErr, ok := err.(*exec.ExitError); ok && len(exitErr.Stderr) > 0 {
			return out, fmt.Errorf("%w\nStderr: %s", err, string(exitErr.Stderr))
		}
	}
	return out, err
}

// sshOptions are used by both ssh and scp. The timeouts make them give up
// instead of hanging when the VM or the port forwarding to it stops
// responding: after 10s when connecting, and after 3 unanswered keepalives,
// 5s apart, once connected. Long running commands are not affected, as the
// keepalives are answered meanwhile.
var sshOptions = []string{
	"-o", "UserKnownHostsFile=/dev/null",
	"-o", "StrictHostKeyChecking=no",
	"-o", "IdentitiesOnly=yes",
	"-o", "ConnectTimeout=10",
	"-o", "ServerAliveInterval=5",
	"-o", "ServerAliveCountMax=3",
}

func (h *SuiteHelper) SSHCommand(cmd ...string) *exec.Cmd {
	args := append(slices.Clone(sshOptions),
		"-i", h.PrivateKeyFile,
		"-p", strconv.Itoa(h.Cfg.SSHPort),
		fmt.Sprintf("%s@127.0.0.1", h.Cfg.IgnitionUser), "--", strings.Join(cmd, " "))
	return exec.Command("ssh", args...) // #nosec G204
}

func (h *SuiteHelper) scp(src, dst string) error {
	args := append(slices.Clone(sshOptions),
		"-i", h.PrivateKeyFile,
		"-P", strconv.Itoa(h.Cfg.SSHPort),
		src, dst)
	sshCmd := exec.Command("scp", args...) // #nosec G204
	sshCmd.Stderr = os.Stderr
	sshCmd.Stdout = os.Stdout
	return sshCmd.Run()
}

func (h *SuiteHelper) SCPToVM(src, dst string) error {
	return h.scp(src, fmt.Sprintf("%s@127.0.0.1:%s", h.Cfg.IgnitionUser, dst))

}

func (h *SuiteHelper) SCPFromVM(src, dst string) error {
	return h.scp(fmt.Sprintf("%s@127.0.0.1:%s", h.Cfg.IgnitionUser, src), dst)
}

// gvproxyAPITimeout bounds each gvproxy API request, so that a stalled request
// fails its spec instead of hanging until the package timeout.
const gvproxyAPITimeout = 10 * time.Second

func (h *SuiteHelper) NewGvproxyAPIClient() *gvproxyclient.Client {
	return gvproxyclient.New(&http.Client{
		Timeout: gvproxyAPITimeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", h.Sock())
			},
		},
	}, "http://base")
}

func (h *SuiteHelper) ReportAfterSuite() bool {
	ginkgo.ReportAfterSuite("performance summary", func(report ginkgo.Report) {
		e2e.PrintPerformanceSummary(report)
	})
	return true
}
