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
	// SockName is the file name of the gvproxy API socket in RunDir.
	SockName     string
	SSHPort      int
	IgnitionUser string
	PasswordHash string
	KeyPrefix    string
	IgnPrefix    string
	ArtifactType string
	FormatType   string

	DeployTestCompanion bool

	// ConfigureGvproxy and SetupVM receive the per-run directory, where
	// sockets and other files that must not outlive the suite go.
	ConfigureGvproxy func(cmd *types.GvproxyCommand, runDir string)
	ModifyGvproxyCmd func(cmd *exec.Cmd) *exec.Cmd
	SetupVM          func(imagePath, ignFile, runDir string) (*exec.Cmd, error)
	PreSetup         func()
	// ExtraGvproxySockets are file names in RunDir of other sockets that
	// gvproxy creates, to wait for before starting the VM.
	ExtraGvproxySockets []string
}

type SuiteHelper struct {
	Cfg    SuiteConfig
	TmpDir string
	BinDir string
	// RunDir holds the unix sockets and other per-run files. It is unique
	// to each run and removed when the suite ends, so files left behind by
	// an aborted run cannot make the next one fail. It is set by SetupSuite.
	RunDir         string
	Host           *exec.Cmd
	Client         *exec.Cmd
	PrivateKeyFile string
	PublicKeyFile  string
	IgnFile        string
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

// Path returns the path of name in RunDir.
func (h *SuiteHelper) Path(name string) string {
	return filepath.Join(h.RunDir, name)
}

// Sock returns the path of the gvproxy API socket. It is only known once
// SetupSuite has run.
func (h *SuiteHelper) Sock() string {
	return h.Path(h.Cfg.SockName)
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

	publicKey, err := CreateSSHKeys(h.PublicKeyFile, h.PrivateKeyFile)
	gomega.Expect(err).ShouldNot(gomega.HaveOccurred())

	err = CreateIgnition(h.IgnFile, publicKey, h.Cfg.IgnitionUser, h.Cfg.PasswordHash)
	gomega.Expect(err).ShouldNot(gomega.HaveOccurred())

	h.Host = h.gvproxyCmd()
	if h.Cfg.ModifyGvproxyCmd != nil {
		h.Host = h.Cfg.ModifyGvproxyCmd(h.Host)
	}
	h.Host.Stderr = os.Stderr
	h.Host.Stdout = os.Stdout
	gomega.Expect(h.Host.Start()).Should(gomega.Succeed())

	waitSockets := []string{h.Sock()}
	for _, name := range h.Cfg.ExtraGvproxySockets {
		waitSockets = append(waitSockets, h.Path(name))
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
		err = h.SCP(filepath.Join(h.BinDir, "test-companion"), "/tmp/test-companion")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())

		cmd := h.SSHCommand("sudo /tmp/test-companion")
		gomega.Expect(cmd.Start()).ShouldNot(gomega.HaveOccurred())
		time.Sleep(5 * time.Second)
	}
}

func (h *SuiteHelper) TeardownSuite() {
	// Process is nil when Start failed.
	for _, cmd := range []*exec.Cmd{h.Host, h.Client} {
		if cmd == nil || cmd.Process == nil {
			continue
		}
		if err := cmd.Process.Kill(); err != nil {
			log.Error(err)
		}
	}
}

// sshExecTimeout bounds one command run with SSHExec. The slowest is the
// one-time iperf3 install with rpm-ostree; the workloads take seconds.
const sshExecTimeout = 10 * time.Minute

// SSHExec runs cmd in the guest and returns its output. The command is
// stopped after sshExecTimeout, so a stalled guest fails the spec instead of
// blocking until the suite times out.
func (h *SuiteHelper) SSHExec(cmd ...string) ([]byte, error) {
	return e2e.OutputWithin(sshExecTimeout, func(ctx context.Context) *exec.Cmd {
		return h.sshCommand(ctx, cmd...)
	})
}

// SSHCommand returns an ssh command that runs cmd in the guest with no time
// limit, for processes that run for the whole suite.
func (h *SuiteHelper) SSHCommand(cmd ...string) *exec.Cmd {
	return h.sshCommand(context.Background(), cmd...)
}

func (h *SuiteHelper) sshCommand(ctx context.Context, cmd ...string) *exec.Cmd {
	return exec.CommandContext(ctx, "ssh",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "StrictHostKeyChecking=no",
		"-o", "IdentitiesOnly=yes",
		// gvproxy accepts the forwarded connection before the guest's sshd
		// is up; bound the connect and handshake so a readiness probe
		// cannot hang there.
		"-o", "ConnectTimeout=10",
		// Probe a silent link every 5 s and give up after 6 missed replies,
		// so a guest that stops answering is noticed in about 30 s.
		"-o", "ServerAliveInterval=5",
		"-o", "ServerAliveCountMax=6",
		"-i", h.PrivateKeyFile,
		"-p", strconv.Itoa(h.Cfg.SSHPort),
		fmt.Sprintf("%s@127.0.0.1", h.Cfg.IgnitionUser), "--", strings.Join(cmd, " ")) // #nosec G204
}

func (h *SuiteHelper) SCP(src, dst string) error {
	sshCmd := exec.Command("scp",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "StrictHostKeyChecking=no",
		"-o", "IdentitiesOnly=yes",
		"-o", "ConnectTimeout=10",
		"-o", "ServerAliveInterval=5",
		"-o", "ServerAliveCountMax=6",
		"-i", h.PrivateKeyFile,
		"-P", strconv.Itoa(h.Cfg.SSHPort),
		src,
		fmt.Sprintf("%s@127.0.0.1:%s", h.Cfg.IgnitionUser, dst)) // #nosec G204
	sshCmd.Stderr = os.Stderr
	sshCmd.Stdout = os.Stdout
	return sshCmd.Run()
}

func (h *SuiteHelper) SCPFromVM(src, dst string) error {
	sshCmd := exec.Command("scp",
		"-o", "UserKnownHostsFile=/dev/null",
		"-o", "StrictHostKeyChecking=no",
		"-o", "IdentitiesOnly=yes",
		"-o", "ConnectTimeout=10",
		"-o", "ServerAliveInterval=5",
		"-o", "ServerAliveCountMax=6",
		"-i", h.PrivateKeyFile,
		"-P", strconv.Itoa(h.Cfg.SSHPort),
		fmt.Sprintf("%s@127.0.0.1:%s", h.Cfg.IgnitionUser, src),
		dst) // #nosec G204
	sshCmd.Stderr = os.Stderr
	sshCmd.Stdout = os.Stdout
	return sshCmd.Run()
}

// apiRequestTimeout bounds one request to gvproxy's API, such as Expose or
// Unexpose, so a gvproxy that stops answering fails the spec instead of
// blocking until the suite times out.
const apiRequestTimeout = 30 * time.Second

func (h *SuiteHelper) NewGvproxyAPIClient() *gvproxyclient.Client {
	var dialer net.Dialer
	return gvproxyclient.New(&http.Client{
		Timeout: apiRequestTimeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, "unix", h.Sock())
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
