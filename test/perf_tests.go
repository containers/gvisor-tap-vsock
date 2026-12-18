package e2e

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"github.com/onsi/ginkgo/v2"
	"github.com/onsi/gomega"
)

const (
	iperf3Port = "5201"

	// udpBitrate is the load offered by the UDP throughput tests. Without
	// -b, iperf3 limits UDP to 1 Mbit/s, which says nothing about what the
	// path can carry. A fixed rate keeps results comparable between runs.
	udpBitrate = "1G"

	// iperf3ClientTimeout bounds each iperf3 client run, which sends data
	// for 10s, so that a server which stops responding fails the spec
	// instead of blocking it, and its cleanup, until the go test timeout.
	iperf3ClientTimeout = time.Minute

	// After being idle, the paths measured by the port forwarding and HTTP
	// tests (this process, gvproxy, and for traffic to the VM, the
	// hypervisor and the VM) take a few hundred operations to reach their
	// steady speed, and can be twice as slow at first. These tests warm up
	// before measuring, so that their results do not depend on the specs
	// which ran before, and measure enough operations that a hiccup weighs
	// little in the result.
	//
	// The HTTP test warms up for warmupDuration, then measures for
	// measureDuration.
	warmupDuration  = time.Second
	measureDuration = 3 * time.Second
	// The port forwarding test uses counts instead: gvproxy logs each API
	// call, so a few seconds of calls would add tens of thousands of lines
	// to the test output.
	exposeWarmupCycles  = 500
	exposeMeasureCycles = 1000
)

func iperf3Executable() string {
	for _, binary := range []string{"iperf3", "iperf3-darwin"} {
		path, err := exec.LookPath(binary)
		if err == nil && path != "" {
			return path
		}
	}
	return ""
}

// startIperf3Server starts a one-off iperf3 server on the host and waits
// until it listens, as Start only means that the process was created.
//
// Readiness is taken from the "Server listening on" line, which iperf3 prints
// once its socket is listening, rather than from a probe connection: a
// connection which does not complete the iperf3 handshake makes the server
// close its listening socket and listen again, and a client connecting in
// between would be refused.
func startIperf3Server() {
	server := exec.Command(iperf3Executable(), "-s", "-1", "--forceflush", "-p", iperf3Port) // #nosec G204
	server.Stderr = ginkgo.GinkgoWriter
	stdout, err := server.StdoutPipe()
	gomega.Expect(err).NotTo(gomega.HaveOccurred())
	gomega.Expect(server.Start()).To(gomega.Succeed())

	listening := make(chan bool, 1)
	outputDone := make(chan struct{})
	go func() {
		defer close(outputDone)
		found := false
		scanner := bufio.NewScanner(stdout)
		for scanner.Scan() {
			if !found && strings.HasPrefix(scanner.Text(), "Server listening on") {
				found = true
				listening <- true
			}
		}
		// keep reading so that a full pipe never blocks the server
		_, _ = io.Copy(io.Discard, stdout)
		if !found {
			listening <- false
		}
	}()
	ginkgo.DeferCleanup(func() {
		_ = server.Process.Kill()
		// all output must be read before Wait closes the pipe
		<-outputDone
		_ = server.Wait()
	})

	select {
	case ok := <-listening:
		gomega.Expect(ok).To(gomega.BeTrue(), "iperf3 server exited before listening")
	case <-time.After(10 * time.Second):
		ginkgo.Fail("timed out waiting for the iperf3 server to listen")
	}
}

// not a sync.Once: a failed install must be retried by the next spec
var iperf3Installed bool

func ensureIperf3InVM(props BasicTestProps) {
	if iperf3Installed {
		return
	}
	_, err := props.SSHExec("which iperf3 || sudo rpm-ostree install --apply-live --assumeyes iperf3")
	gomega.Expect(err).NotTo(gomega.HaveOccurred())
	iperf3Installed = true
}

func PerfIperf3Tests(props BasicTestProps) {
	ginkgo.BeforeEach(func() {
		gomega.Expect(iperf3Executable()).NotTo(gomega.BeEmpty(), "iperf3 must be installed on the host")
		ensureIperf3InVM(props)
	})

	ginkgo.It("should measure TCP throughput from VM to host", func() {
		startIperf3Server()

		out, err := iperf3ClientInVM(props, "")
		gomega.Expect(err).NotTo(gomega.HaveOccurred(), string(out))

		result, err := ParseIperf3JSON(out)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		ginkgo.AddReportEntry("tcp_vm_to_host_sent", FormatMbps(result.End.SumSent.BitsPerSecond))
		ginkgo.AddReportEntry("tcp_vm_to_host_received", FormatMbps(result.End.SumReceived.BitsPerSecond))
	})

	ginkgo.It("should measure TCP throughput from host to VM", func() {
		startIperf3Server()

		out, err := iperf3ClientInVM(props, "-R")
		gomega.Expect(err).NotTo(gomega.HaveOccurred(), string(out))

		result, err := ParseIperf3JSON(out)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		ginkgo.AddReportEntry("tcp_host_to_vm_sent", FormatMbps(result.End.SumSent.BitsPerSecond))
		ginkgo.AddReportEntry("tcp_host_to_vm_received", FormatMbps(result.End.SumReceived.BitsPerSecond))
	})

	ginkgo.It("should measure UDP throughput from VM to host", func() {
		startIperf3Server()

		out, err := iperf3ClientInVM(props, "-u -b "+udpBitrate)
		gomega.Expect(err).NotTo(gomega.HaveOccurred(), string(out))

		result, err := ParseIperf3JSON(out)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		addUDPReportEntries("udp_vm_to_host", result)
	})

	ginkgo.It("should measure UDP throughput from host to VM", func() {
		startIperf3Server()

		out, err := iperf3ClientInVM(props, "-R -u -b "+udpBitrate)
		gomega.Expect(err).NotTo(gomega.HaveOccurred(), string(out))

		result, err := ParseIperf3JSON(out)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		addUDPReportEntries("udp_host_to_vm", result)
	})
}

// iperf3ClientInVM runs an iperf3 client in the VM against the server on the
// host and returns its JSON output. It is bounded by a timeout in the VM:
// the ssh keepalives are answered while iperf3 waits, so ssh alone would
// not give up on a server which stopped responding.
func iperf3ClientInVM(props BasicTestProps, args string) ([]byte, error) {
	out, err := props.SSHExec(fmt.Sprintf("timeout %d /usr/bin/iperf3 -c host.containers.internal %s --json",
		int(iperf3ClientTimeout.Seconds()), args))
	// timeout exits with 124 when the command did not finish in time
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 124 {
		err = fmt.Errorf("iperf3 in the VM did not finish within %s: %w", iperf3ClientTimeout, err)
	}
	return out, err
}

func addUDPReportEntries(prefix string, result *Iperf3Result) {
	ginkgo.AddReportEntry(prefix+"_sent", FormatMbps(result.End.SumSent.BitsPerSecond))
	ginkgo.AddReportEntry(prefix+"_received", FormatMbps(result.End.SumReceived.BitsPerSecond))
	ginkgo.AddReportEntry(prefix+"_lost_pct", fmt.Sprintf("%.2f%%", result.End.SumReceived.LostPercent))
}

func startIperf3ServerInVM(props BasicTestProps) {
	_, _ = props.SSHExec("kill $(cat /tmp/iperf3.pid) 2>/dev/null; sleep 0.5")
	_, err := props.SSHExec("/usr/bin/iperf3 --server --daemon --pidfile /tmp/iperf3.pid")
	gomega.Expect(err).NotTo(gomega.HaveOccurred())
	ginkgo.DeferCleanup(func() { _, _ = props.SSHExec("kill $(cat /tmp/iperf3.pid) 2>/dev/null") })

	// --daemon forks before the server binds its port. Wait in the VM, with
	// a timeout there, rather than polling with one SSH call per attempt.
	_, err = props.SSHExec(fmt.Sprintf(`timeout 10 sh -c 'until ss -Htln "sport = :%s" | grep -q .; do sleep 0.2; done'`, iperf3Port))
	gomega.Expect(err).NotTo(gomega.HaveOccurred(), "iperf3 server in the VM did not start listening")
}

// exposeTCPAndUDP forwards local to remote for both TCP and UDP. Each
// forward is removed when the spec ends, including the TCP one when the UDP
// exposure fails, so that it does not make later specs fail.
func exposeTCPAndUDP(client interface {
	Expose(req *types.ExposeRequest) error
	Unexpose(req *types.UnexposeRequest) error
}, local, remote string) {
	for _, protocol := range []types.TransportProtocol{types.TCP, types.UDP} {
		gomega.Expect(client.Expose(&types.ExposeRequest{
			Local: local, Remote: remote, Protocol: protocol,
		})).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() {
			_ = client.Unexpose(&types.UnexposeRequest{Local: local, Protocol: protocol})
		})
	}
}

func runIperf3Command(args ...string) (*Iperf3Result, error) {
	ctx, cancel := context.WithTimeout(context.Background(), iperf3ClientTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, iperf3Executable(), args...).Output() // #nosec G204
	if ctx.Err() != nil {
		return nil, fmt.Errorf("iperf3 did not finish within %s: %s", iperf3ClientTimeout, out)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %s", err, out)
	}

	return ParseIperf3JSON(out)
}

func PerfIperf3PortForwardedTests(props BasicTestProps) {
	ginkgo.BeforeEach(func() {
		gomega.Expect(iperf3Executable()).NotTo(gomega.BeEmpty(), "iperf3 must be installed on the host")
		gomega.Expect(props.GvproxyAPIClient).NotTo(gomega.BeNil(), "GvproxyAPIClient is required")
		ensureIperf3InVM(props)
	})

	ginkgo.It("should measure TCP throughput host to VM via port forwarding", func() {
		client := props.GvproxyAPIClient()
		gomega.Expect(client.Expose(&types.ExposeRequest{
			Local:    "127.0.0.1:5201",
			Remote:   "192.168.127.2:5201",
			Protocol: types.TCP,
		})).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() {
			_ = client.Unexpose(&types.UnexposeRequest{Local: "127.0.0.1:5201", Protocol: types.TCP})
		})

		startIperf3ServerInVM(props)

		result, err := runIperf3Command("-c", "127.0.0.1", "--json")
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		ginkgo.AddReportEntry("tcp_fwd_host_to_vm_sent", FormatMbps(result.End.SumSent.BitsPerSecond))
		ginkgo.AddReportEntry("tcp_fwd_host_to_vm_received", FormatMbps(result.End.SumReceived.BitsPerSecond))
	})

	ginkgo.It("should measure TCP throughput VM to host via port forwarding", func() {
		client := props.GvproxyAPIClient()
		gomega.Expect(client.Expose(&types.ExposeRequest{
			Local:    "127.0.0.1:5201",
			Remote:   "192.168.127.2:5201",
			Protocol: types.TCP,
		})).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() {
			_ = client.Unexpose(&types.UnexposeRequest{Local: "127.0.0.1:5201", Protocol: types.TCP})
		})

		startIperf3ServerInVM(props)

		result, err := runIperf3Command("-c", "127.0.0.1", "-R", "--json")
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		ginkgo.AddReportEntry("tcp_fwd_vm_to_host_sent", FormatMbps(result.End.SumSent.BitsPerSecond))
		ginkgo.AddReportEntry("tcp_fwd_vm_to_host_received", FormatMbps(result.End.SumReceived.BitsPerSecond))
	})

	ginkgo.It("should measure UDP throughput host to VM via port forwarding", func() {
		client := props.GvproxyAPIClient()
		exposeTCPAndUDP(client, "127.0.0.1:5201", "192.168.127.2:5201")

		startIperf3ServerInVM(props)

		result, err := runIperf3Command("-c", "127.0.0.1", "-u", "-b", udpBitrate, "--length", "9216", "--json")
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		addUDPReportEntries("udp_fwd_host_to_vm", result)
	})

	ginkgo.It("should measure UDP throughput VM to host via port forwarding", func() {
		client := props.GvproxyAPIClient()
		exposeTCPAndUDP(client, "127.0.0.1:5201", "192.168.127.2:5201")

		startIperf3ServerInVM(props)

		result, err := runIperf3Command("-c", "127.0.0.1", "-u", "-R", "-b", udpBitrate, "--length", "9216", "--json")
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		addUDPReportEntries("udp_fwd_vm_to_host", result)
	})
}

func PerfLatencyTests(props BasicTestProps) {
	ginkgo.It("should measure ICMP latency to gateway", func() {
		out, err := props.SSHExec("ping -c 50 -i 0.1 192.168.127.1")
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		stats, err := ParsePingStats(string(out))
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		ginkgo.AddReportEntry("ping_gateway_min_ms", fmt.Sprintf("%.3f", stats.Min))
		ginkgo.AddReportEntry("ping_gateway_avg_ms", fmt.Sprintf("%.3f", stats.Avg))
		ginkgo.AddReportEntry("ping_gateway_max_ms", fmt.Sprintf("%.3f", stats.Max))
		ginkgo.AddReportEntry("ping_gateway_mdev_ms", fmt.Sprintf("%.3f", stats.Mdev))
	})

	ginkgo.It("should measure ICMP latency to external host via NAT", func() {
		out, err := props.SSHExec("ping -c 20 -i 0.2 -W 5 1.1.1.1")
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		stats, err := ParsePingStats(string(out))
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		ginkgo.AddReportEntry("ping_external_min_ms", fmt.Sprintf("%.3f", stats.Min))
		ginkgo.AddReportEntry("ping_external_avg_ms", fmt.Sprintf("%.3f", stats.Avg))
		ginkgo.AddReportEntry("ping_external_max_ms", fmt.Sprintf("%.3f", stats.Max))
		ginkgo.AddReportEntry("ping_external_mdev_ms", fmt.Sprintf("%.3f", stats.Mdev))
	})
}

func PerfDNSTests(props BasicTestProps) {
	ginkgo.It("should measure internal DNS resolution latency", func() {
		out, err := props.SSHExec("for i in $(seq 1 100); do dig +noall +comments +stats @192.168.127.1 host.containers.internal 2>&1; done")
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		times, err := ParseDNSQueryTimes(string(out), 100)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		sort.Ints(times.Times)
		p95idx := int(float64(len(times.Times)) * 0.95)
		if p95idx >= len(times.Times) {
			p95idx = len(times.Times) - 1
		}

		ginkgo.AddReportEntry("dns_internal_avg_ms", fmt.Sprintf("%.1f", times.Avg))
		ginkgo.AddReportEntry("dns_internal_p95_ms", fmt.Sprintf("%d", times.Times[p95idx]))
		ginkgo.AddReportEntry("dns_internal_max_ms", fmt.Sprintf("%d", times.Times[len(times.Times)-1]))
	})

	ginkgo.It("should measure external DNS resolution latency", func() {
		out, err := props.SSHExec("for i in $(seq 1 10); do dig +noall +comments +stats @192.168.127.1 redhat.com 2>&1; done")
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		times, err := ParseDNSQueryTimes(string(out), 10)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		sort.Ints(times.Times)

		ginkgo.AddReportEntry("dns_external_avg_ms", fmt.Sprintf("%.1f", times.Avg))
		ginkgo.AddReportEntry("dns_external_max_ms", fmt.Sprintf("%d", times.Times[len(times.Times)-1]))
	})
}

func PerfPortForwardingTests(props BasicTestProps) {
	ginkgo.It("should measure port forwarding setup and teardown latency", func() {
		gomega.Expect(props.GvproxyAPIClient).NotTo(gomega.BeNil(), "GvproxyAPIClient is required")

		client := props.GvproxyAPIClient()
		var exposeTimes, unexposeTimes []time.Duration
		// exposeAndUnexpose cycles through 50 local ports
		exposeAndUnexpose := func(i int) {
			port := fmt.Sprintf("127.0.0.1:%d", 10000+i%50)

			start := time.Now()
			err := client.Expose(&types.ExposeRequest{
				Local:  port,
				Remote: "192.168.127.2:8080",
			})
			exposeTimes = append(exposeTimes, time.Since(start))
			gomega.Expect(err).NotTo(gomega.HaveOccurred())

			start = time.Now()
			err = client.Unexpose(&types.UnexposeRequest{
				Local: port,
			})
			unexposeTimes = append(unexposeTimes, time.Since(start))
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
		}

		// see exposeWarmupCycles
		for i := 0; i < exposeWarmupCycles; i++ {
			exposeAndUnexpose(i)
		}
		exposeTimes, unexposeTimes = nil, nil
		for i := 0; i < exposeMeasureCycles; i++ {
			exposeAndUnexpose(i)
		}

		exposeAvg := avgDuration(exposeTimes)
		unexposeAvg := avgDuration(unexposeTimes)
		exposeP95 := percentileDuration(exposeTimes, 0.95)
		unexposeP95 := percentileDuration(unexposeTimes, 0.95)

		ginkgo.AddReportEntry("expose_avg_us", fmt.Sprintf("%d", exposeAvg.Microseconds()))
		ginkgo.AddReportEntry("expose_p95_us", fmt.Sprintf("%d", exposeP95.Microseconds()))
		ginkgo.AddReportEntry("unexpose_avg_us", fmt.Sprintf("%d", unexposeAvg.Microseconds()))
		ginkgo.AddReportEntry("unexpose_p95_us", fmt.Sprintf("%d", unexposeP95.Microseconds()))
	})
}

func PerfIperf3ParallelTests(props BasicTestProps) {
	ginkgo.BeforeEach(func() {
		gomega.Expect(iperf3Executable()).NotTo(gomega.BeEmpty(), "iperf3 must be installed on the host")
		ensureIperf3InVM(props)
	})

	for _, streams := range []int{1, 4, 8} {
		ginkgo.It(fmt.Sprintf("should measure TCP throughput with %d parallel streams", streams), func() {
			startIperf3Server()

			out, err := iperf3ClientInVM(props, fmt.Sprintf("-P %d", streams))
			gomega.Expect(err).NotTo(gomega.HaveOccurred(), string(out))

			result, err := ParseIperf3JSON(out)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())

			ginkgo.AddReportEntry(fmt.Sprintf("tcp_%d_streams_sent", streams), FormatMbps(result.End.SumSent.BitsPerSecond))
			ginkgo.AddReportEntry(fmt.Sprintf("tcp_%d_streams_received", streams), FormatMbps(result.End.SumReceived.BitsPerSecond))
		})
	}
}

func PerfIperf3PayloadTests(props BasicTestProps) {
	ginkgo.BeforeEach(func() {
		gomega.Expect(iperf3Executable()).NotTo(gomega.BeEmpty(), "iperf3 must be installed on the host")
		ensureIperf3InVM(props)
	})

	for _, length := range []int{128, 512, 1460, 9216} {
		ginkgo.It(fmt.Sprintf("should measure UDP throughput with %d byte payload", length), func() {
			startIperf3Server()

			out, err := iperf3ClientInVM(props, fmt.Sprintf("-u -b %s --length %d", udpBitrate, length))
			gomega.Expect(err).NotTo(gomega.HaveOccurred(), string(out))

			result, err := ParseIperf3JSON(out)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())

			addUDPReportEntries(fmt.Sprintf("udp_%d_bytes", length), result)
		})
	}
}

func PerfHTTPTests(props BasicTestProps) {
	ginkgo.It("should measure HTTP request rate through port forwarding", func() {
		gomega.Expect(props.GvproxyAPIClient).NotTo(gomega.BeNil(), "GvproxyAPIClient is required")

		client := props.GvproxyAPIClient()
		gomega.Expect(client.Expose(&types.ExposeRequest{
			Local:  "127.0.0.1:9090",
			Remote: "192.168.127.2:8080",
		})).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() {
			_ = client.Unexpose(&types.UnexposeRequest{Local: "127.0.0.1:9090"})
		})

		// Bound each request: Eventually cannot interrupt a callback blocked
		// on a stalled connection, and neither can the request loop below.
		httpClient := &http.Client{Timeout: 2 * time.Second}

		// Wait for the forwarded port to become reachable
		gomega.Eventually(func(g gomega.Gomega) {
			resp, err := httpClient.Get("http://127.0.0.1:9090")
			g.Expect(err).ShouldNot(gomega.HaveOccurred())
			g.Expect(readAndClose(resp)).To(gomega.Succeed())
			g.Expect(resp.StatusCode).To(gomega.Equal(http.StatusOK))
		}).WithTimeout(10 * time.Second).WithPolling(500 * time.Millisecond).Should(gomega.Succeed())

		// Reading each body to the end makes every request include the whole
		// response, fails on a truncated one, and lets the client reuse the
		// connection: closing an unread body closes the connection, or not,
		// depending on whether the body had already arrived.
		get := func() {
			resp, err := httpClient.Get("http://127.0.0.1:9090")
			gomega.Expect(err).NotTo(gomega.HaveOccurred())
			gomega.Expect(readAndClose(resp)).To(gomega.Succeed())
			gomega.Expect(resp.StatusCode).To(gomega.Equal(http.StatusOK))
		}

		// see warmupDuration
		for warmupEnd := time.Now().Add(warmupDuration); time.Now().Before(warmupEnd); {
			get()
		}

		iterations := 0
		start := time.Now()
		for time.Since(start) < measureDuration {
			get()
			iterations++
		}
		elapsed := time.Since(start)

		reqPerSec := float64(iterations) / elapsed.Seconds()
		avgLatencyMs := elapsed.Seconds() / float64(iterations) * 1000

		ginkgo.AddReportEntry("http_fwd_requests_per_sec", fmt.Sprintf("%.1f", reqPerSec))
		ginkgo.AddReportEntry("http_fwd_avg_latency_ms", fmt.Sprintf("%.2f", avgLatencyMs))
	})
}

// readAndClose reads the response body to the end, then closes it.
func readAndClose(resp *http.Response) error {
	_, err := io.Copy(io.Discard, resp.Body)
	if closeErr := resp.Body.Close(); err == nil {
		err = closeErr
	}
	return err
}

func avgDuration(durations []time.Duration) time.Duration {
	var total time.Duration
	for _, d := range durations {
		total += d
	}
	return total / time.Duration(len(durations))
}

func percentileDuration(durations []time.Duration, p float64) time.Duration {
	sorted := make([]time.Duration, len(durations))
	copy(sorted, durations)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	idx := int(float64(len(sorted)) * p)
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}
