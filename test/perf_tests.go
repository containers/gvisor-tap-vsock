package e2e

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"github.com/onsi/ginkgo/v2"
	"github.com/onsi/gomega"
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

// udpBitrate is the rate iperf3 sends UDP at, set with PERF_UDP_BITRATE
// (iperf3 -b syntax, such as "500M"). Without -b, iperf3 sends UDP at only
// 1 Mbit/s, which measures nothing about throughput.
func udpBitrate() string {
	if rate := os.Getenv("PERF_UDP_BITRATE"); rate != "" {
		return rate
	}
	return "1G"
}

// iperf3Client runs an iperf3 client and returns its output. The server is
// started just before the client, so the client retries while it reports that
// it cannot connect yet; the server runs with -1, so probing it first would
// use up its one test.
// hostIperf3Timeout bounds one host-side iperf3 client run; a run takes
// about 10 s, so a stalled one fails the spec instead of blocking the suite.
const hostIperf3Timeout = 2 * time.Minute

func iperf3Client(run func() ([]byte, error)) []byte {
	ginkgo.GinkgoHelper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		out, err := run()
		if err == nil {
			return out
		}
		if !strings.Contains(string(out), "unable to connect") || time.Now().After(deadline) {
			gomega.Expect(err).NotTo(gomega.HaveOccurred(), "iperf3 client: %s", out)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// iperf3Installed remembers only a successful install, so a spec after a
// failed download tries again instead of assuming iperf3 is there.
var iperf3Installed onceOnSuccess

func ensureIperf3InVM(props BasicTestProps) {
	err := iperf3Installed.Do(func() error {
		_, err := props.SSHExec("which iperf3 || sudo rpm-ostree install --apply-live --assumeyes iperf3")
		return err
	})
	gomega.Expect(err).NotTo(gomega.HaveOccurred())
}

func PerfIperf3Tests(props BasicTestProps) {
	ginkgo.BeforeEach(func() {
		gomega.Expect(iperf3Executable()).NotTo(gomega.BeEmpty(), "iperf3 must be installed on the host")
		ensureIperf3InVM(props)
	})

	ginkgo.It("should measure TCP throughput from VM to host", func() {
		iperf3Path := iperf3Executable()
		server := exec.Command(iperf3Path, "-s", "-1") // #nosec G204
		gomega.Expect(server.Start()).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() { _ = server.Process.Kill() })

		out := iperf3Client(func() ([]byte, error) {
			return props.SSHExec("/usr/bin/iperf3 -c host.containers.internal --json")
		})

		result, err := ParseIperf3JSON(out)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		ginkgo.AddReportEntry("tcp_vm_to_host_sent", FormatMbps(result.End.SumSent.BitsPerSecond))
		ginkgo.AddReportEntry("tcp_vm_to_host_received", FormatMbps(result.End.SumReceived.BitsPerSecond))
	})

	ginkgo.It("should measure TCP throughput from host to VM", func() {
		iperf3Path := iperf3Executable()
		server := exec.Command(iperf3Path, "-s", "-1") // #nosec G204
		gomega.Expect(server.Start()).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() { _ = server.Process.Kill() })

		out := iperf3Client(func() ([]byte, error) {
			return props.SSHExec("/usr/bin/iperf3 -c host.containers.internal -R --json")
		})

		result, err := ParseIperf3JSON(out)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		ginkgo.AddReportEntry("tcp_host_to_vm_sent", FormatMbps(result.End.SumSent.BitsPerSecond))
		ginkgo.AddReportEntry("tcp_host_to_vm_received", FormatMbps(result.End.SumReceived.BitsPerSecond))
	})

	ginkgo.It("should measure UDP throughput from VM to host", func() {
		iperf3Path := iperf3Executable()
		server := exec.Command(iperf3Path, "-s", "-1") // #nosec G204
		gomega.Expect(server.Start()).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() { _ = server.Process.Kill() })

		out := iperf3Client(func() ([]byte, error) {
			return props.SSHExec("/usr/bin/iperf3 -c host.containers.internal -u -b " + udpBitrate() + " --json")
		})

		result, err := ParseIperf3JSON(out)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		ginkgo.AddReportEntry("udp_vm_to_host_sent", FormatMbps(result.End.SumSent.BitsPerSecond))
		ginkgo.AddReportEntry("udp_vm_to_host_received", FormatMbps(result.End.SumReceived.BitsPerSecond))
		ginkgo.AddReportEntry("udp_vm_to_host_lost_pct", fmt.Sprintf("%.2f%%", result.End.SumReceived.LostPercent))
	})

	ginkgo.It("should measure UDP throughput from host to VM", func() {
		iperf3Path := iperf3Executable()
		server := exec.Command(iperf3Path, "-s", "-1") // #nosec G204
		gomega.Expect(server.Start()).To(gomega.Succeed())
		ginkgo.DeferCleanup(func() { _ = server.Process.Kill() })

		out := iperf3Client(func() ([]byte, error) {
			return props.SSHExec("/usr/bin/iperf3 -c host.containers.internal -R -u -b " + udpBitrate() + " --json")
		})

		result, err := ParseIperf3JSON(out)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		ginkgo.AddReportEntry("udp_host_to_vm_sent", FormatMbps(result.End.SumSent.BitsPerSecond))
		ginkgo.AddReportEntry("udp_host_to_vm_received", FormatMbps(result.End.SumReceived.BitsPerSecond))
		ginkgo.AddReportEntry("udp_host_to_vm_lost_pct", fmt.Sprintf("%.2f%%", result.End.SumReceived.LostPercent))
	})
}

func startIperf3ServerInVM(props BasicTestProps) {
	_, _ = props.SSHExec("kill $(cat /tmp/iperf3.pid) 2>/dev/null; sleep 0.5")
	_, err := props.SSHExec("/usr/bin/iperf3 --server --daemon --pidfile /tmp/iperf3.pid")
	gomega.Expect(err).NotTo(gomega.HaveOccurred())
	// --daemon returns before the server listens. A forwarded client that
	// connects too early is accepted by gvproxy and then dropped, which
	// iperf3 reports as a control socket error rather than a refused
	// connection, so wait for the listener (up to 10s).
	out, err := props.SSHExec("for i in $(seq 1 50); do ss -Hltn 'sport = :5201' | grep -q . && exit 0; sleep 0.2; done; exit 1")
	gomega.Expect(err).NotTo(gomega.HaveOccurred(), "iperf3 server in the VM is not listening on 5201: %s", out)
}

func exposeTCPAndUDP(client interface {
	Expose(req *types.ExposeRequest) error
	Unexpose(req *types.UnexposeRequest) error
}, local, remote string) {
	gomega.Expect(client.Expose(&types.ExposeRequest{
		Local: local, Remote: remote, Protocol: types.TCP,
	})).To(gomega.Succeed())
	if err := client.Expose(&types.ExposeRequest{
		Local: local, Remote: remote, Protocol: types.UDP,
	}); err != nil {
		// Do not leave the TCP forward behind for the next spec.
		_ = client.Unexpose(&types.UnexposeRequest{Local: local, Protocol: types.TCP})
		gomega.Expect(err).NotTo(gomega.HaveOccurred())
	}
}

func unexposeTCPAndUDP(client interface {
	Unexpose(req *types.UnexposeRequest) error
}, local string) {
	_ = client.Unexpose(&types.UnexposeRequest{Local: local, Protocol: types.TCP})
	_ = client.Unexpose(&types.UnexposeRequest{Local: local, Protocol: types.UDP})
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
		ginkgo.DeferCleanup(func() { _, _ = props.SSHExec("kill $(cat /tmp/iperf3.pid) 2>/dev/null") })

		iperf3Path := iperf3Executable()
		out := iperf3Client(func() ([]byte, error) {
			return OutputWithin(hostIperf3Timeout, func(ctx context.Context) *exec.Cmd {
				return exec.CommandContext(ctx, iperf3Path, "-c", "127.0.0.1", "--json") // #nosec G204
			})
		})

		result, err := ParseIperf3JSON(out)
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
		ginkgo.DeferCleanup(func() { _, _ = props.SSHExec("kill $(cat /tmp/iperf3.pid) 2>/dev/null") })

		iperf3Path := iperf3Executable()
		out := iperf3Client(func() ([]byte, error) {
			return OutputWithin(hostIperf3Timeout, func(ctx context.Context) *exec.Cmd {
				return exec.CommandContext(ctx, iperf3Path, "-c", "127.0.0.1", "-R", "--json") // #nosec G204
			})
		})

		result, err := ParseIperf3JSON(out)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		ginkgo.AddReportEntry("tcp_fwd_vm_to_host_sent", FormatMbps(result.End.SumSent.BitsPerSecond))
		ginkgo.AddReportEntry("tcp_fwd_vm_to_host_received", FormatMbps(result.End.SumReceived.BitsPerSecond))
	})

	ginkgo.It("should measure UDP throughput host to VM via port forwarding", func() {
		client := props.GvproxyAPIClient()
		exposeTCPAndUDP(client, "127.0.0.1:5201", "192.168.127.2:5201")
		ginkgo.DeferCleanup(func() { unexposeTCPAndUDP(client, "127.0.0.1:5201") })

		startIperf3ServerInVM(props)
		ginkgo.DeferCleanup(func() { _, _ = props.SSHExec("kill $(cat /tmp/iperf3.pid) 2>/dev/null") })

		iperf3Path := iperf3Executable()
		out := iperf3Client(func() ([]byte, error) {
			return OutputWithin(hostIperf3Timeout, func(ctx context.Context) *exec.Cmd {
				return exec.CommandContext(ctx, iperf3Path, "-c", "127.0.0.1", "-u", "-b", udpBitrate(), "--length", "9216", "--json") // #nosec G204
			})
		})

		result, err := ParseIperf3JSON(out)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		ginkgo.AddReportEntry("udp_fwd_host_to_vm_sent", FormatMbps(result.End.SumSent.BitsPerSecond))
		ginkgo.AddReportEntry("udp_fwd_host_to_vm_received", FormatMbps(result.End.SumReceived.BitsPerSecond))
		ginkgo.AddReportEntry("udp_fwd_host_to_vm_lost_pct", fmt.Sprintf("%.2f%%", result.End.SumReceived.LostPercent))
	})

	ginkgo.It("should measure UDP throughput VM to host via port forwarding", func() {
		client := props.GvproxyAPIClient()
		exposeTCPAndUDP(client, "127.0.0.1:5201", "192.168.127.2:5201")
		ginkgo.DeferCleanup(func() { unexposeTCPAndUDP(client, "127.0.0.1:5201") })

		startIperf3ServerInVM(props)
		ginkgo.DeferCleanup(func() { _, _ = props.SSHExec("kill $(cat /tmp/iperf3.pid) 2>/dev/null") })

		iperf3Path := iperf3Executable()
		out := iperf3Client(func() ([]byte, error) {
			return OutputWithin(hostIperf3Timeout, func(ctx context.Context) *exec.Cmd {
				return exec.CommandContext(ctx, iperf3Path, "-c", "127.0.0.1", "-u", "-R", "-b", udpBitrate(), "--length", "9216", "--json") // #nosec G204
			})
		})

		result, err := ParseIperf3JSON(out)
		gomega.Expect(err).NotTo(gomega.HaveOccurred())

		ginkgo.AddReportEntry("udp_fwd_vm_to_host_sent", FormatMbps(result.End.SumSent.BitsPerSecond))
		ginkgo.AddReportEntry("udp_fwd_vm_to_host_received", FormatMbps(result.End.SumReceived.BitsPerSecond))
		ginkgo.AddReportEntry("udp_fwd_vm_to_host_lost_pct", fmt.Sprintf("%.2f%%", result.End.SumReceived.LostPercent))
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

// digLoop returns a shell command that queries the gateway's DNS server for
// name the given number of times. +comments prints each response's status
// for ParseDNSQueryTimes to check. The loop keeps going after a failed query
// and exits non-zero at the end, so the output covers every query.
func digLoop(queries int, name string) string {
	return fmt.Sprintf("rc=0; for i in $(seq 1 %d); do dig +noall +comments +stats @192.168.127.1 %s 2>&1 || rc=1; done; exit $rc", queries, name)
}

func PerfDNSTests(props BasicTestProps) {
	ginkgo.It("should measure internal DNS resolution latency", func() {
		const queries = 100
		out, err := props.SSHExec(digLoop(queries, "host.containers.internal"))
		gomega.Expect(err).NotTo(gomega.HaveOccurred(), "dig: %s", out)

		times, err := ParseDNSQueryTimes(string(out), queries)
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
		const queries = 10
		out, err := props.SSHExec(digLoop(queries, "redhat.com"))
		gomega.Expect(err).NotTo(gomega.HaveOccurred(), "dig: %s", out)

		times, err := ParseDNSQueryTimes(string(out), queries)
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
		const iterations = 50
		exposeTimes := make([]time.Duration, 0, iterations)
		unexposeTimes := make([]time.Duration, 0, iterations)

		for i := 0; i < iterations; i++ {
			port := fmt.Sprintf("127.0.0.1:%d", 10000+i)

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
		streams := streams
		ginkgo.It(fmt.Sprintf("should measure TCP throughput with %d parallel streams", streams), func() {
			iperf3Path := iperf3Executable()
			server := exec.Command(iperf3Path, "-s", "-1") // #nosec G204
			gomega.Expect(server.Start()).To(gomega.Succeed())
			ginkgo.DeferCleanup(func() { _ = server.Process.Kill() })

			out := iperf3Client(func() ([]byte, error) {
				return props.SSHExec(fmt.Sprintf("/usr/bin/iperf3 -c host.containers.internal -P %d --json", streams))
			})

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
		length := length
		ginkgo.It(fmt.Sprintf("should measure UDP throughput with %d byte payload", length), func() {
			iperf3Path := iperf3Executable()
			server := exec.Command(iperf3Path, "-s", "-1") // #nosec G204
			gomega.Expect(server.Start()).To(gomega.Succeed())
			ginkgo.DeferCleanup(func() { _ = server.Process.Kill() })

			out := iperf3Client(func() ([]byte, error) {
				return props.SSHExec(fmt.Sprintf("/usr/bin/iperf3 -c host.containers.internal -u -b %s --length %d --json", udpBitrate(), length))
			})

			result, err := ParseIperf3JSON(out)
			gomega.Expect(err).NotTo(gomega.HaveOccurred())

			ginkgo.AddReportEntry(fmt.Sprintf("udp_%d_bytes_sent", length), FormatMbps(result.End.SumSent.BitsPerSecond))
			ginkgo.AddReportEntry(fmt.Sprintf("udp_%d_bytes_received", length), FormatMbps(result.End.SumReceived.BitsPerSecond))
			ginkgo.AddReportEntry(fmt.Sprintf("udp_%d_bytes_lost_pct", length), fmt.Sprintf("%.2f%%", result.End.SumReceived.LostPercent))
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

		// Wait for the forwarded port to become reachable
		gomega.Eventually(func(g gomega.Gomega) {
			g.Expect(httpGetBody("http://127.0.0.1:9090")).To(gomega.Succeed())
		}).WithTimeout(10 * time.Second).WithPolling(500 * time.Millisecond).Should(gomega.Succeed())

		const iterations = 200
		start := time.Now()
		for i := 0; i < iterations; i++ {
			gomega.Expect(httpGetBody("http://127.0.0.1:9090")).To(gomega.Succeed())
		}
		elapsed := time.Since(start)

		reqPerSec := float64(iterations) / elapsed.Seconds()
		avgLatencyMs := elapsed.Seconds() / float64(iterations) * 1000

		ginkgo.AddReportEntry("http_fwd_requests_per_sec", fmt.Sprintf("%.1f", reqPerSec))
		ginkgo.AddReportEntry("http_fwd_avg_latency_ms", fmt.Sprintf("%.2f", avgLatencyMs))
	})
}

// perfHTTPClient bounds each request, including reading its body, so a guest
// that stops responding fails the spec instead of blocking the suite.
var perfHTTPClient = &http.Client{Timeout: 10 * time.Second}

// httpGetBody sends a GET and reads the whole response body, so a request
// only counts once its response has fully arrived, and the connection can be
// reused for the next one.
func httpGetBody(url string) error {
	resp, err := perfHTTPClient.Get(url) // #nosec G107
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return fmt.Errorf("reading response body: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unexpected status %s", resp.Status)
	}
	return nil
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
