package e2e

import (
	"os"
	"strings"

	"github.com/onsi/ginkgo/v2"
	"github.com/onsi/gomega"
)

// skipWithoutIPv6Internet skips specs that need the host to reach the IPv6
// internet. Many hosts and ISPs are IPv4-only, so they only run when
// TEST_IPV6_INTERNET is set.
func skipWithoutIPv6Internet() {
	if os.Getenv("TEST_IPV6_INTERNET") == "" {
		ginkgo.Skip("needs IPv6 internet access from the host; set TEST_IPV6_INTERNET=1 to run")
	}
}

// nslookupAnswer returns the answer section of nslookup output, without the
// "Server:" and "Address:" lines that describe the resolver itself.
func nslookupAnswer(out []byte) string {
	_, answer, found := strings.Cut(strings.ToLower(string(out)), "\nname:")
	if !found {
		return ""
	}
	return "name:" + answer
}

// defaultRouteIface is a shell expression for the interface of the IPv6
// default route ("default via fe80::1 dev eth0 proto ra ...").
const defaultRouteIface = "$(ip -6 route show default | awk '{print $5}')"

func BasicIPv6ConnectivityTests(props BasicTestProps) {
	ginkgo.It("should configure the IPv6 address via DHCPv6", func() {
		out, err := props.SSHExec("ip -6 addr show dev $(ip route | grep '^default' | awk '{print $5}')")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(string(out)).To(gomega.MatchRegexp(`inet6 fd00::[0-9a-f]+/`))
	})

	ginkgo.It("should configure the IPv6 default route", func() {
		out, err := props.SSHExec("ip -6 route show default")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(string(out)).To(gomega.ContainSubstring("fe80::1"))
	})

	ginkgo.It("should configure IPv6 dns settings", func() {
		out, err := props.SSHExec("cat /etc/resolv.conf")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(string(out)).To(gomega.ContainSubstring("fd00::1"))
	})

	ginkgo.It("should have link-local IPv6 address", func() {
		out, err := props.SSHExec("ip -6 addr show scope link")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(string(out)).To(gomega.MatchRegexp(`inet6 fe80::[0-9a-f:]+/64`))
	})

	ginkgo.It("should ping6 the IPv6 gateway", func() {
		out, err := props.SSHExec("ping6 -c2 fd00::1")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(string(out)).To(gomega.ContainSubstring("2 packets transmitted, 2 received"))
	})

	ginkgo.It("should keep the gateway as default router after neighbor discovery", func() {
		// Resolve fe80::1 again through Neighbor Discovery. The gateway's
		// Neighbor Advertisement must have the Router flag: without it the
		// guest stops treating fe80::1 as a router and drops its default
		// route (RFC 4861 Section 7.2.5).
		iface := defaultRouteIface
		_, err := props.SSHExec("sudo ip -6 neigh del fe80::1 dev " + iface + "; ping -6 -c1 -W2 fe80::1%" + iface + " >/dev/null 2>&1; true")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Eventually(func(g gomega.Gomega) {
			out, err := props.SSHExec("ip -6 neigh show fe80::1")
			g.Expect(err).ShouldNot(gomega.HaveOccurred())
			g.Expect(string(out)).To(gomega.ContainSubstring("router"))
		}).Should(gomega.Succeed())

		out, err := props.SSHExec("ip -6 route show default")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(string(out)).To(gomega.ContainSubstring("fe80::1"))
	})

	// The specs below open a real connection to the external IPv6 internet
	// through gvproxy's TCP forwarder (which dials the destination from the
	// host). Unlike the checks above, they depend on the host actually having
	// IPv6 egress, so they fail on an IPv4-only host/ISP. This is what proves
	// end-to-end IPv6 connectivity rather than just internal configuration.
	//
	// -6 forces IPv6 so there is no silent fallback to IPv4.

	ginkgo.It("should reach an external IPv6 host by literal address", func() {
		skipWithoutIPv6Internet()
		// Connect to Cloudflare's public resolver over its global IPv6 address.
		// This isolates IPv6 routing from DNS: no AAAA lookup is involved.
		// -k skips TLS verification since we connect by literal address.
		out, err := props.SSHExec("curl -6 -k -sS -o /dev/null -w '%{http_code}' --max-time 15 https://[2606:4700:4700::1111]")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(string(out)).To(gomega.MatchRegexp(`^[1-5][0-9]{2}$`))
	})

	ginkgo.It("should reach an external IPv6 host by name", func() {
		skipWithoutIPv6Internet()
		// Exercises the full path: AAAA resolution via gvproxy's DNS plus IPv6
		// routing to the resolved address.
		out, err := props.SSHExec("curl -6 -sS -o /dev/null -w '%{http_code}' --max-time 15 https://ipv6.google.com")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(string(out)).To(gomega.MatchRegexp(`^[1-5][0-9]{2}$`))
	})
}

func BasicIPv6DNSTests(props BasicTestProps) {
	ginkgo.It("should resolve www.redhat.com AAAA record", func() {
		// The lookup goes to the host resolver over IPv4, so it works
		// without IPv6 internet access.
		out, err := props.SSHExec("nslookup -query=AAAA www.redhat.com")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(nslookupAnswer(out)).To(gomega.MatchRegexp(`(?m)^address:\s+[0-9a-f]*:[0-9a-f:]+\s*$`))
	})

	ginkgo.It("should resolve gateway.containers.internal AAAA record", func() {
		out, err := props.SSHExec("nslookup -query=AAAA gateway.containers.internal")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(nslookupAnswer(out)).To(gomega.MatchRegexp(`(?m)^name:\s+gateway\.containers\.internal\s*\naddress:\s+fd00::1\s*$`))
	})

	ginkgo.It("should resolve gateway.docker.internal AAAA record", func() {
		out, err := props.SSHExec("nslookup -query=AAAA gateway.docker.internal")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(nslookupAnswer(out)).To(gomega.MatchRegexp(`(?m)^name:\s+gateway\.docker\.internal\s*\naddress:\s+fd00::1\s*$`))
	})
}
