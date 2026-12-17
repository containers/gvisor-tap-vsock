package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"testing"
	"time"

	"github.com/containers/gvisor-tap-vsock/pkg/services/filter"
	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"github.com/foxcpp/go-mockdns"
	"github.com/miekg/dns"
	"github.com/onsi/ginkgo/v2"
	"github.com/onsi/gomega"
	log "github.com/sirupsen/logrus"
	"github.com/stretchr/testify/require"
)

func TestSuite(t *testing.T) {
	gomega.RegisterFailHandler(ginkgo.Fail)
	ginkgo.RunSpecs(t, "gvisor-tap-vsock dns suit")
}

var _ = ginkgo.Describe("dns add test", func() {
	var server *Server

	ginkgo.BeforeEach(func() {
		server, _ = New(nil, nil, []types.Zone{}, nil, nil)
	})

	ginkgo.It("should add dns zone with ip", func() {
		req := types.Zone{
			Name:      "internal.",
			DefaultIP: net.ParseIP("192.168.0.1"),
		}
		gomega.Expect(server.addZone(req)).To(gomega.Succeed())

		gomega.Expect(server.handler.zones).To(gomega.Equal([]types.Zone{req}))
	})

	ginkgo.It("should add dns zone with record", func() {
		req := types.Zone{
			Name: "internal.",
			Records: []types.Record{{
				Name: "crc.testiing",
				IP:   net.ParseIP("192.168.0.2"),
			}},
		}
		gomega.Expect(server.addZone(req)).To(gomega.Succeed())

		gomega.Expect(server.handler.zones).To(gomega.Equal([]types.Zone{req}))
	})

	ginkgo.It("should add dns zone with record and ip", func() {
		ipReq := types.Zone{
			Name:      "dynamic.internal.",
			DefaultIP: net.ParseIP("192.168.0.1"),
		}
		recordReq := types.Zone{
			Name: "internal.",
			Records: []types.Record{{
				Name: "crc.testiing",
				IP:   net.ParseIP("192.168.0.2"),
			}},
		}
		gomega.Expect(server.addZone(ipReq)).To(gomega.Succeed())
		gomega.Expect(server.addZone(recordReq)).To(gomega.Succeed())

		gomega.Expect(server.handler.zones).To(gomega.Equal([]types.Zone{ipReq, recordReq}))
	})

	ginkgo.It("should add new zone to existing zone with default ip", func() {
		ipReq := types.Zone{
			Name:      "internal.",
			DefaultIP: net.ParseIP("192.168.0.1"),
		}
		gomega.Expect(server.addZone(ipReq)).To(gomega.Succeed())
		recordReq := types.Zone{
			Name: "internal.",
			Records: []types.Record{{
				Name: "crc.testing",
				IP:   net.ParseIP("192.168.0.2"),
			}},
		}
		gomega.Expect(server.addZone(recordReq)).To(gomega.Succeed())

		gomega.Expect(server.handler.zones).To(gomega.Equal([]types.Zone{{
			Name: "internal.",
			Records: []types.Record{{
				Name: "crc.testing",
				IP:   net.ParseIP("192.168.0.2"),
			}},
		}}))
	})

	ginkgo.It("should add new zone to existing zone with records", func() {
		ipReq := types.Zone{
			Name: "internal.",
			Records: []types.Record{{
				Name: "crc.testing",
				IP:   net.ParseIP("192.168.0.2"),
			}},
		}
		gomega.Expect(server.addZone(ipReq)).To(gomega.Succeed())
		recordReq := types.Zone{
			Name: "internal.",
			Records: []types.Record{{
				Name: "crc.testing",
				IP:   net.ParseIP("192.168.0.3"),
			}},
		}
		gomega.Expect(server.addZone(recordReq)).To(gomega.Succeed())

		gomega.Expect(server.handler.zones).To(gomega.Equal([]types.Zone{{
			Name: "internal.",
			Records: []types.Record{{
				Name: "crc.testing",
				IP:   net.ParseIP("192.168.0.3"),
			}, {
				Name: "crc.testing",
				IP:   net.ParseIP("192.168.0.2"),
			}},
		}}))
	})

	ginkgo.It("should add new zone to existing zone with records", func() {
		ipReq := types.Zone{
			Name: "internal.",
			Records: []types.Record{{
				Name: "crc.testing",
				IP:   net.ParseIP("192.168.0.2"),
			}},
		}
		gomega.Expect(server.addZone(ipReq)).To(gomega.Succeed())
		recordReq := types.Zone{
			Name: "internal.",
			Records: []types.Record{{
				Name: "crc.testing",
				IP:   net.ParseIP("192.168.0.3"),
			}},
		}
		gomega.Expect(server.addZone(recordReq)).To(gomega.Succeed())

		gomega.Expect(server.handler.zones).To(gomega.Equal([]types.Zone{{
			Name: "internal.",
			Records: []types.Record{{
				Name: "crc.testing",
				IP:   net.ParseIP("192.168.0.3"),
			}, {
				Name: "crc.testing",
				IP:   net.ParseIP("192.168.0.2"),
			}},
		}}))
	})

	ginkgo.It("should retain the order of zones", func() {
		server, _ = New(nil, nil, []types.Zone{
			{
				Name:      "crc.testing.",
				DefaultIP: net.ParseIP("192.168.127.2"),
			},
			{
				Name: "testing.",
				Records: []types.Record{
					{
						Name: "host",
						IP:   net.ParseIP("192.168.127.3"),
					},
				},
			},
		}, nil, nil)
		gomega.Expect(server.addZone(types.Zone{
			Name: "testing.",
			Records: []types.Record{
				{
					Name: "gateway",
					IP:   net.ParseIP("192.168.127.1"),
				},
			},
		})).To(gomega.Succeed())
		gomega.Expect(server.handler.zones).To(gomega.Equal([]types.Zone{
			{
				Name:      "crc.testing.",
				DefaultIP: net.ParseIP("192.168.127.2"),
			},
			{
				Name: "testing.",
				Records: []types.Record{
					{
						Name: "gateway",
						IP:   net.ParseIP("192.168.127.1"),
					},
					{
						Name: "host",
						IP:   net.ParseIP("192.168.127.3"),
					},
				},
			},
		}))
	})

	ginkgo.It("Should pass DNS requests to default system DNS server", func() {
		m := &dns.Msg{
			MsgHdr: dns.MsgHdr{
				Authoritative:     false,
				AuthenticatedData: false,
				CheckingDisabled:  false,
				RecursionDesired:  true,
				Opcode:            0,
			},
			Question: make([]dns.Question, 1),
		}

		m.Question[0] = dns.Question{
			Name:   "redhat.com.",
			Qtype:  1,
			Qclass: 1,
		}

		server.handler.addAnswers(m)

		gomega.Expect(m.Answer[0].Header().Name).To(gomega.Equal("redhat.com."))
		gomega.Expect(m.Answer[0].String()).To(gomega.SatisfyAny(gomega.ContainSubstring("34.235.198.240"), gomega.ContainSubstring("52.200.142.250")))
	})

	ginkgo.It("should match existing zones case-insensitively", func() {
		gomega.Expect(server.addZone(types.Zone{
			Name:      "internal.",
			DefaultIP: net.ParseIP("192.168.0.1"),
		})).To(gomega.Succeed())
		gomega.Expect(server.addZone(types.Zone{
			Name: "Internal.",
			Records: []types.Record{{
				Name: "api",
				IP:   net.ParseIP("192.168.0.2"),
			}},
		})).To(gomega.Succeed())
		gomega.Expect(server.handler.zones).To(gomega.HaveLen(1))
		gomega.Expect(server.handler.zones[0].Name).To(gomega.Equal("internal."))
	})

	ginkgo.It("should preserve Protected flag when merging into existing zone", func() {
		server, _ = New(nil, nil, []types.Zone{
			{Name: "system.internal.", Protected: true, DefaultIP: net.ParseIP("10.0.0.1")},
		}, nil, nil)
		err := server.addZone(types.Zone{
			Name:    "system.internal.",
			Records: []types.Record{{Name: "api", IP: net.ParseIP("10.0.0.2")}},
		})
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("protected zone"))
	})

	ginkgo.It("should set Protected to false for newly added zones", func() {
		gomega.Expect(server.addZone(types.Zone{
			Name:      "sneaky.zone.",
			Protected: true,
			DefaultIP: net.ParseIP("10.0.0.1"),
		})).To(gomega.Succeed())
		gomega.Expect(server.handler.zones[0].Protected).To(gomega.BeFalse())
	})

})

var _ = ginkgo.Describe("dns zone validation", func() {
	var server *Server

	ginkgo.BeforeEach(func() {
		server, _ = New(nil, nil, []types.Zone{
			{
				Name:      "containers.internal.",
				Protected: true,
				DefaultIP: net.ParseIP("192.168.127.1"),
			},
			{
				Name:      "docker.internal.",
				Protected: true,
				DefaultIP: net.ParseIP("192.168.127.1"),
			},
		}, nil, nil)
	})

	ginkgo.It("should reject empty zone name", func() {
		err := server.validateZone(types.Zone{Name: ""})
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("zone name is required"))
	})

	ginkgo.It("should reject zone name without trailing dot", func() {
		err := server.validateZone(types.Zone{Name: "example.com"})
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("fully qualified"))
	})

	ginkgo.It("should reject zone name with invalid characters", func() {
		err := server.validateZone(types.Zone{Name: "my zone!.local."})
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("invalid characters"))
	})

	ginkgo.It("should reject zone name with path traversal characters", func() {
		err := server.validateZone(types.Zone{Name: "../etc/passwd."})
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("invalid DNS zone name"))
	})

	ginkgo.It("should reject root zone", func() {
		err := server.validateZone(types.Zone{
			Name:      ".",
			DefaultIP: net.ParseIP("1.2.3.4"),
		})
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("root zone"))
	})

	ginkgo.It("should reject overwriting protected zone containers.internal.", func() {
		err := server.addZone(types.Zone{
			Name:      "containers.internal.",
			DefaultIP: net.ParseIP("1.2.3.4"),
		})
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("protected zone"))
	})

	ginkgo.It("should reject overwriting protected zone docker.internal.", func() {
		err := server.addZone(types.Zone{
			Name:      "docker.internal.",
			DefaultIP: net.ParseIP("1.2.3.4"),
		})
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("protected zone"))
	})

	ginkgo.It("should reject protected zone case-insensitively", func() {
		err := server.addZone(types.Zone{
			Name:      "Docker.Internal.",
			DefaultIP: net.ParseIP("1.2.3.4"),
		})
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("protected zone"))
	})

	ginkgo.It("should reject zone with no records and no default IP", func() {
		err := server.validateZone(types.Zone{Name: "blackhole.local."})
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("at least one record or a default IP"))
	})

	ginkgo.It("should reject zone with unspecified default IP and no records", func() {
		err := server.validateZone(types.Zone{
			Name:      "test.local.",
			DefaultIP: net.ParseIP("0.0.0.0"),
		})
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("at least one record or a default IP"))
	})

	ginkgo.It("should reject record name with invalid characters", func() {
		err := server.validateZone(types.Zone{
			Name: "myapp.local.",
			Records: []types.Record{
				{Name: "../../etc/passwd", IP: net.ParseIP("10.0.0.1")},
			},
		})
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("invalid characters"))
	})

	ginkgo.It("should accept record name with underscores", func() {
		err := server.validateZone(types.Zone{
			Name: "myapp.local.",
			Records: []types.Record{
				{Name: "_sip._tcp", IP: net.ParseIP("10.0.0.1")},
			},
		})
		gomega.Expect(err).ToNot(gomega.HaveOccurred())
	})

	ginkgo.It("should reject record with empty name", func() {
		err := server.validateZone(types.Zone{
			Name: "myapp.local.",
			Records: []types.Record{
				{Name: "", IP: net.ParseIP("10.0.0.1")},
			},
		})
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("record name is required"))
	})

	ginkgo.It("should reject record without IP or regexp", func() {
		err := server.validateZone(types.Zone{
			Name: "myapp.local.",
			Records: []types.Record{
				{Name: "api"},
			},
		})
		gomega.Expect(err).To(gomega.HaveOccurred())
		gomega.Expect(err.Error()).To(gomega.ContainSubstring("must have an IP or regexp"))
	})

	ginkgo.It("should accept valid custom zone", func() {
		err := server.validateZone(types.Zone{
			Name:      "myapp.local.",
			DefaultIP: net.ParseIP("10.0.0.1"),
		})
		gomega.Expect(err).ToNot(gomega.HaveOccurred())
	})

	ginkgo.It("should accept valid zone with records", func() {
		err := server.validateZone(types.Zone{
			Name: "myapp.local.",
			Records: []types.Record{
				{Name: "api", IP: net.ParseIP("10.0.0.1")},
				{Name: "web", IP: net.ParseIP("10.0.0.2")},
			},
		})
		gomega.Expect(err).ToNot(gomega.HaveOccurred())
	})

	ginkgo.It("should accept zone with no records and only default IP", func() {
		err := server.validateZone(types.Zone{
			Name:      "wildcard.local.",
			DefaultIP: net.ParseIP("10.0.0.1"),
		})
		gomega.Expect(err).ToNot(gomega.HaveOccurred())
	})

	ginkgo.It("should accept record with regexp and no IP", func() {
		err := server.validateZone(types.Zone{
			Name: "myapp.local.",
			Records: []types.Record{
				{Name: "wildcard", Regexp: regexp.MustCompile(".*")},
			},
		})
		gomega.Expect(err).ToNot(gomega.HaveOccurred())
	})

	ginkgo.It("should accept zone name with hyphens", func() {
		err := server.validateZone(types.Zone{
			Name:      "my-app.local.",
			DefaultIP: net.ParseIP("10.0.0.1"),
		})
		gomega.Expect(err).ToNot(gomega.HaveOccurred())
	})

	ginkgo.It("should not protect zones that were not in the initial configuration", func() {
		err := server.validateZone(types.Zone{
			Name:      "custom.zone.",
			DefaultIP: net.ParseIP("10.0.0.1"),
		})
		gomega.Expect(err).ToNot(gomega.HaveOccurred())
	})
})

var _ = ginkgo.Describe("TXT records", func() {

	var cleanup func()
	var vsockResolver *net.Resolver
	var upstream upstreamResolver

	const longTxtDomain = "long.txt.test."         // 20230601._domainkey.gmail.com
	const multipleTxtDomain = "multiple.txt.test." // google.com

	ginkgo.BeforeEach(func() {
		var nameserver string
		var err error

		const txt = "abcdefghijklmnopqrstuvwxyz012456789"
		const longTxt = txt + txt + txt + txt + txt + txt + txt + txt
		upstream = &mockdns.Resolver{
			Zones: map[string]mockdns.Zone{
				longTxtDomain: {
					TXT: []string{longTxt},
				},
				multipleTxtDomain: {
					TXT: []string{"AAAAAAA", "BBBBBBB"},
				},
			},
		}

		nameserver, cleanup, err = startDNSServer(upstream, nil)
		gomega.Expect(err).To(gomega.BeNil())
		time.Sleep(100 * time.Millisecond)

		vsockResolver = &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				d := net.Dialer{}
				return d.DialContext(ctx, network, nameserver)
			},
		}
	})

	ginkgo.AfterEach(func() {
		if cleanup != nil {
			cleanup()
			// TODO port conflict race condition.
			time.Sleep(100 * time.Millisecond)
		}
	})

	ginkgo.When("There are long TXT Records", func() {

		hasLongString := func(records []string) bool {
			for _, txt := range records {
				if len(txt) > 255 {
					return true
				}
			}
			return false
		}
		ginkgo.It("Should produce the same result as upstream Resolver", func() {

			upstreamRecords, err := upstream.LookupTXT(context.Background(), longTxtDomain)
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(hasLongString(upstreamRecords)).To(gomega.BeTrue(), "Expected at least one TXT string longer than 255 bytes")

			vsockRecords, err := vsockResolver.LookupTXT(context.Background(), longTxtDomain)
			gomega.Expect(err).To(gomega.BeNil())

			gomega.Expect(vsockRecords).To(gomega.Equal(upstreamRecords))

		})

	})

	ginkgo.When("there are multiple TXT Records", func() {
		ginkgo.It("Should produce the same result as upstream Resolver", func() {
			upstreamRecords, err := upstream.LookupTXT(context.Background(), multipleTxtDomain)
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(len(upstreamRecords)).To(gomega.BeNumerically(">", 1), "Expected more than one TXT record")

			vsockRecords, err := vsockResolver.LookupTXT(context.Background(), multipleTxtDomain)
			gomega.Expect(err).To(gomega.BeNil())

			gomega.Expect(vsockRecords).To(gomega.ConsistOf(upstreamRecords))

		})
	})

})

var _ = ginkgo.Describe("forwarding unhandled record types", func() {
	var (
		mockSrv *mockdns.Server
		server  *Server
	)

	const (
		aaaaDomain = "aaaa.example.org."
		ptrName    = "2.1.168.192.in-addr.arpa."
		ptrTarget  = "host.example.org."
		leakedTxt  = "leaked-txt-record"
	)

	ginkgo.BeforeEach(func() {
		var err error
		mockSrv, err = mockdns.NewServer(map[string]mockdns.Zone{
			aaaaDomain: {
				AAAA: []string{"fe80::1"},
			},
			ptrName: {
				PTR: []string{ptrTarget},
			},
		}, false)
		gomega.Expect(err).ToNot(gomega.HaveOccurred())

		// upstream backs the net.Resolver code paths (A, AAAA, TXT, etc.);
		// nameservers below backs the raw-forward code path used for
		// SOA/PTR/CAA/...
		upstream := &mockdns.Resolver{
			Zones: map[string]mockdns.Zone{
				aaaaDomain: {
					A:    []string{"192.0.2.1"},
					AAAA: []string{"2001:db8::1"},
					TXT:  []string{leakedTxt},
				},
			},
		}
		server, err = NewWithUpstreamResolver(nil, nil, []types.Zone{}, upstream, nil, nil)
		gomega.Expect(err).ToNot(gomega.HaveOccurred())
		// Point the raw forwarder at the mock upstream server. Its AAAA
		// response intentionally differs from the typed resolver's response.
		server.handler.nameservers = func() []string { return []string{mockSrv.LocalAddr().String()} }
	})

	ginkgo.AfterEach(func() {
		if mockSrv != nil {
			_ = mockSrv.Close()
		}
	})

	query := func(name string, qtype uint16) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion(name, qtype)
		server.handler.addAnswers(m)
		return m
	}

	ginkgo.It("should forward SOA queries", func() {
		m := query("example.org.", dns.TypeSOA)
		gomega.Expect(m.Rcode).To(gomega.Equal(dns.RcodeSuccess))
		gomega.Expect(m.Answer).To(gomega.HaveLen(1))
		_, ok := m.Answer[0].(*dns.SOA)
		gomega.Expect(ok).To(gomega.BeTrue(), "expected an SOA answer")
	})

	ginkgo.It("should resolve AAAA queries and omit IPv4 results", func() {
		m := query(aaaaDomain, dns.TypeAAAA)
		gomega.Expect(m.Rcode).To(gomega.Equal(dns.RcodeSuccess))
		gomega.Expect(m.Answer).To(gomega.HaveLen(1))
		aaaa, ok := m.Answer[0].(*dns.AAAA)
		gomega.Expect(ok).To(gomega.BeTrue(), "expected an AAAA answer")
		gomega.Expect(aaaa.AAAA.String()).To(gomega.Equal("2001:db8::1"))
	})

	ginkgo.It("should forward PTR queries", func() {
		m := query(ptrName, dns.TypePTR)
		gomega.Expect(m.Rcode).To(gomega.Equal(dns.RcodeSuccess))
		gomega.Expect(m.Answer).To(gomega.HaveLen(1))
		ptr, ok := m.Answer[0].(*dns.PTR)
		gomega.Expect(ok).To(gomega.BeTrue(), "expected a PTR answer")
		gomega.Expect(ptr.Ptr).To(gomega.Equal(ptrTarget))
	})

	ginkgo.It("should not forward queries for names owned by a local zone", func() {
		// aaaaDomain falls under this zone's suffix. Names owned by a local
		// zone should return NODATA for non-A queries rather than reaching
		// either the typed resolver (AAAA, TXT) or raw forwarder (SOA).
		zoneIP := net.ParseIP("192.168.127.5")
		err := server.addZone(types.Zone{
			Name:      "example.org.",
			DefaultIP: zoneIP,
		})
		gomega.Expect(err).ToNot(gomega.HaveOccurred())

		// A queries are already answered locally from the zone and must not
		// be forwarded.
		a := query(aaaaDomain, dns.TypeA)
		gomega.Expect(a.Answer).To(gomega.HaveLen(1))
		aRecord, ok := a.Answer[0].(*dns.A)
		gomega.Expect(ok).To(gomega.BeTrue(), "expected an A answer")
		gomega.Expect(aRecord.A.Equal(zoneIP)).To(gomega.BeTrue())

		aaaa := query(aaaaDomain, dns.TypeAAAA)
		gomega.Expect(aaaa.Answer).To(gomega.BeEmpty(), "AAAA query for a name owned by a local zone must not be forwarded to the real upstream nameservers")

		soa := query(aaaaDomain, dns.TypeSOA)
		gomega.Expect(soa.Answer).To(gomega.BeEmpty(), "SOA query for a name owned by a local zone must not be forwarded to the real upstream nameservers")

		txt := query(aaaaDomain, dns.TypeTXT)
		gomega.Expect(txt.Answer).To(gomega.BeEmpty(), "TXT query for a name owned by a local zone must not be forwarded to the real upstream resolver")
	})

	ginkgo.It("should use the current upstream servers for each forwarded query", func() {
		// A second upstream with a different answer, like the home router's
		// DNS server taking over from a VPN's.
		const otherPtrTarget = "other.example.org."
		otherSrv, err := mockdns.NewServer(map[string]mockdns.Zone{
			ptrName: {
				PTR: []string{otherPtrTarget},
			},
		}, false)
		gomega.Expect(err).ToNot(gomega.HaveOccurred())
		defer func() { _ = otherSrv.Close() }()

		current := []string{mockSrv.LocalAddr().String()}
		server.handler.nameservers = func() []string { return current }
		m := query(ptrName, dns.TypePTR)
		gomega.Expect(m.Answer).To(gomega.HaveLen(1))
		gomega.Expect(m.Answer[0].(*dns.PTR).Ptr).To(gomega.Equal(ptrTarget))

		current = []string{otherSrv.LocalAddr().String()}
		m = query(ptrName, dns.TypePTR)
		gomega.Expect(m.Answer).To(gomega.HaveLen(1))
		gomega.Expect(m.Answer[0].(*dns.PTR).Ptr).To(gomega.Equal(otherPtrTarget))
	})

	ginkgo.It("should return SERVFAIL when the upstream cannot be reached", func() {
		server.handler.client = &dns.Client{Timeout: 200 * time.Millisecond}
		server.handler.nameservers = func() []string { return []string{"127.0.0.1:1"} } // nothing listening
		m := query("example.org.", dns.TypeCAA)
		gomega.Expect(m.Rcode).To(gomega.Equal(dns.RcodeServerFailure))
	})

	ginkgo.It("should keep NOERROR with no answers when no upstream is configured", func() {
		server.handler.nameservers = func() []string { return nil }
		m := query("example.org.", dns.TypeCAA)
		gomega.Expect(m.Rcode).To(gomega.Equal(dns.RcodeSuccess))
		gomega.Expect(m.Answer).To(gomega.BeEmpty())
	})
})

// failingResolver is an upstreamResolver whose lookups all fail with err.
type failingResolver struct {
	err error
}

func (f *failingResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return nil, f.err
}

func (f *failingResolver) LookupCNAME(context.Context, string) (string, error) {
	return "", f.err
}

func (f *failingResolver) LookupMX(context.Context, string) ([]*net.MX, error) {
	return nil, f.err
}

func (f *failingResolver) LookupNS(context.Context, string) ([]*net.NS, error) {
	return nil, f.err
}

func (f *failingResolver) LookupSRV(context.Context, string, string, string) (string, []*net.SRV, error) {
	return "", nil, f.err
}

func (f *failingResolver) LookupTXT(context.Context, string) ([]string, error) {
	return nil, f.err
}

var _ = ginkgo.Describe("upstream lookup errors", func() {
	qtypes := []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME, dns.TypeMX, dns.TypeNS, dns.TypeSRV, dns.TypeTXT}

	query := func(err error, qtype uint16) *dns.Msg {
		server, newErr := NewWithUpstreamResolver(nil, nil, []types.Zone{}, &failingResolver{err: err}, nil, nil)
		gomega.Expect(newErr).ToNot(gomega.HaveOccurred())
		m := new(dns.Msg)
		m.SetQuestion("example.org.", qtype)
		server.handler.addAnswers(m)
		return m
	}

	ginkgo.DescribeTable("should map the lookup error to the right rcode",
		func(err error, expectedRcode int) {
			for _, qtype := range qtypes {
				m := query(err, qtype)
				gomega.Expect(m.Rcode).To(gomega.Equal(expectedRcode),
					"qtype %s: expected %s, got %s", dns.TypeToString[qtype], dns.RcodeToString[expectedRcode], dns.RcodeToString[m.Rcode])
				gomega.Expect(m.Answer).To(gomega.BeEmpty())
			}
		},
		ginkgo.Entry("not found -> NXDOMAIN",
			&net.DNSError{Err: "no such host", Name: "example.org.", IsNotFound: true}, dns.RcodeNameError),
		ginkgo.Entry("wrapped not found -> NXDOMAIN",
			fmt.Errorf("lookup: %w", &net.DNSError{Err: "no such host", Name: "example.org.", IsNotFound: true}), dns.RcodeNameError),
		ginkgo.Entry("timeout -> SERVFAIL",
			&net.DNSError{Err: "i/o timeout", Name: "example.org.", IsTimeout: true}, dns.RcodeServerFailure),
		ginkgo.Entry("temporary failure -> SERVFAIL",
			&net.DNSError{Err: "server misbehaving", Name: "example.org.", IsTemporary: true}, dns.RcodeServerFailure),
		ginkgo.Entry("context canceled -> SERVFAIL",
			context.Canceled, dns.RcodeServerFailure),
		ginkgo.Entry("generic error -> SERVFAIL",
			errors.New("network is unreachable"), dns.RcodeServerFailure),
	)
})

// addressOnlyResolver is an upstreamResolver for a name that has an A record
// and nothing else. Like net.Resolver, it reports "no such host" for the
// record types the name does not have.
type addressOnlyResolver struct {
	failingResolver
	ips []net.IPAddr
}

func (r *addressOnlyResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return r.ips, nil
}

var _ = ginkgo.Describe("name without records of the requested type", func() {
	notFound := &net.DNSError{Err: "no such host", Name: "example.org.", IsNotFound: true}

	query := func(upstream upstreamResolver, qtype uint16) *dns.Msg {
		server, err := NewWithUpstreamResolver(nil, nil, []types.Zone{}, upstream, nil, nil)
		gomega.Expect(err).ToNot(gomega.HaveOccurred())
		m := new(dns.Msg)
		m.SetQuestion("example.org.", qtype)
		server.handler.addAnswers(m)
		return m
	}

	ginkgo.DescribeTable("should answer NOERROR with no records if the name has an address",
		func(qtype uint16) {
			upstream := &addressOnlyResolver{
				failingResolver: failingResolver{err: notFound},
				ips:             []net.IPAddr{{IP: net.ParseIP("192.0.2.1")}},
			}
			m := query(upstream, qtype)
			gomega.Expect(m.Rcode).To(gomega.Equal(dns.RcodeSuccess))
			gomega.Expect(m.Answer).To(gomega.BeEmpty())
		},
		ginkgo.Entry("MX", dns.TypeMX),
		ginkgo.Entry("NS", dns.TypeNS),
		ginkgo.Entry("SRV", dns.TypeSRV),
		ginkgo.Entry("TXT", dns.TypeTXT),
	)

	ginkgo.It("should answer NXDOMAIN if the name has no address either", func() {
		m := query(&failingResolver{err: notFound}, dns.TypeMX)
		gomega.Expect(m.Rcode).To(gomega.Equal(dns.RcodeNameError))
	})

	ginkgo.It("should answer NXDOMAIN if the existence check fails", func() {
		upstream := &addressOnlyResolver{failingResolver: failingResolver{err: notFound}}
		m := query(upstream, dns.TypeTXT)
		gomega.Expect(m.Rcode).To(gomega.Equal(dns.RcodeNameError))
	})
})

type ARecord struct {
	name        string
	expectedIPs []string
}

func TestDNS(t *testing.T) {
	log.Infof("starting test DNS servers")

	upstream := &mockdns.Resolver{
		Zones: map[string]mockdns.Zone{
			"redhat.com.": {
				A: []string{"52.200.142.250", "34.235.198.240"},
			},
		},
	}

	nameserver, cleanup, err := startDNSServer(upstream, nil)
	require.NoError(t, err)
	defer cleanup()
	time.Sleep(100 * time.Millisecond)
	log.Infof("test DNS servers started")

	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{
				Timeout: time.Millisecond * time.Duration(10000),
			}
			log.Infof("dialing %s %s", network, nameserver)

			return d.DialContext(ctx, network, nameserver)
		},
	}
	redhatdotcom := ARecord{
		name:        "redhat.com",
		expectedIPs: []string{"52.200.142.250"},
	}
	record := redhatdotcom
	{
		log.Infof("looking up %s", record.name)
		ipGvisor, err := r.LookupHost(context.Background(), record.name)
		require.NoError(t, err)
		require.Subset(t, ipGvisor, record.expectedIPs)
		log.Infof("ip gvisor: %+v", ipGvisor)

		ipGo, err := net.LookupHost(record.name)
		require.NoError(t, err)
		log.Infof("ip go: %+v", ipGo)
		require.Subset(t, ipGvisor, ipGo)
	}
}

func TestDNSOutboundAllowBlocked(t *testing.T) {
	upstream := &mockdns.Resolver{
		Zones: map[string]mockdns.Zone{
			"allowed.example.com.": {
				A: []string{"1.2.3.4"},
			},
			"blocked.com.": {
				A: []string{"5.6.7.8"},
			},
		},
	}

	allowlist := []*regexp.Regexp{
		regexp.MustCompile(`^.*\.example\.com$`),
	}

	nameserver, cleanup, err := startDNSServer(upstream, allowlist)
	require.NoError(t, err)
	defer cleanup()
	time.Sleep(100 * time.Millisecond)

	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, network, nameserver)
		},
	}

	// Blocked domain should fail.
	_, err = r.LookupHost(context.Background(), "blocked.com")
	requireNXDOMAIN(t, err, "blocked.com should be blocked by outboundAllow")
}

func TestDNSOutboundAllowAllowed(t *testing.T) {
	upstream := &mockdns.Resolver{
		Zones: map[string]mockdns.Zone{
			"allowed.example.com.": {
				A: []string{"1.2.3.4"},
			},
		},
	}

	allowlist := []*regexp.Regexp{
		regexp.MustCompile(`^.*\.example\.com$`),
	}

	nameserver, cleanup, err := startDNSServer(upstream, allowlist)
	require.NoError(t, err)
	defer cleanup()
	time.Sleep(100 * time.Millisecond)

	r := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, network, nameserver)
		},
	}

	// Allowed domain should resolve.
	ips, err := r.LookupHost(context.Background(), "allowed.example.com")
	require.NoError(t, err)
	require.Contains(t, ips, "1.2.3.4")
}

func testResolver(nameserver string) *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			return d.DialContext(ctx, network, nameserver)
		},
	}
}

func TestDNSDynamicAllowlistOnlyEnforces(t *testing.T) {
	upstream := &mockdns.Resolver{
		Zones: map[string]mockdns.Zone{
			"api.github.com.": {A: []string{"1.2.3.4"}},
			"blocked.com.":    {A: []string{"5.6.7.8"}},
		},
	}
	obs := filter.NewFilterObserver(0)
	obs.AddAllowlistDomain("github.com")

	nameserver, cleanup, err := startDNSServerWithObserver(upstream, nil, obs)
	require.NoError(t, err)
	defer cleanup()
	time.Sleep(100 * time.Millisecond)
	r := testResolver(nameserver)

	// With no static patterns, the dynamic allowlist alone must enforce.
	_, err = r.LookupHost(context.Background(), "blocked.com")
	requireNXDOMAIN(t, err, "blocked.com is not in the dynamic allowlist")

	ips, err := r.LookupHost(context.Background(), "api.github.com")
	require.NoError(t, err)
	require.Contains(t, ips, "1.2.3.4")
	require.True(t, obs.ResolvedTo("api.github.com", "1.2.3.4"),
		"answers given to the guest must be recorded for the SNI check")

	// Removing the last dynamic entry keeps enforcement on: nothing resolves.
	obs.RemoveAllowlistDomain("github.com")
	_, err = r.LookupHost(context.Background(), "blocked.com")
	requireNXDOMAIN(t, err, "removing the last entry must not open DNS")
	_, err = r.LookupHost(context.Background(), "api.github.com")
	requireNXDOMAIN(t, err, "api.github.com was removed from the allowlist")
}

// Names under a domain block are answered NXDOMAIN, and the refusal is
// recorded, whether or not an allowlist is enforced; other names resolve.
func TestDNSRefusesBlockedDomains(t *testing.T) {
	upstream := &mockdns.Resolver{
		Zones: map[string]mockdns.Zone{
			"www.blocked.example.": {A: []string{"5.6.7.8"}},
			"other.example.":       {A: []string{"1.2.3.4"}},
		},
	}
	obs := filter.NewFilterObserver(0)
	obs.AddDomainBlocklistEntry("blocked.example", "test")

	nameserver, cleanup, err := startDNSServerWithObserver(upstream, nil, obs)
	require.NoError(t, err)
	defer cleanup()
	time.Sleep(100 * time.Millisecond)
	r := testResolver(nameserver)

	_, err = r.LookupHost(context.Background(), "WWW.Blocked.Example")
	requireNXDOMAIN(t, err, "a blocked name must be answered NXDOMAIN")
	require.False(t, obs.ResolvedTo("www.blocked.example", "5.6.7.8"))
	blocked := obs.GetDNSQueries("blocked")
	require.Len(t, blocked, 1)
	require.Equal(t, "www.blocked.example", blocked[0].Domain)

	ips, err := r.LookupHost(context.Background(), "other.example")
	require.NoError(t, err)
	require.Contains(t, ips, "1.2.3.4")

	// The block also wins over an allowlist entry for the same name.
	obs.AddAllowlistDomain("blocked.example")
	_, err = r.LookupHost(context.Background(), "www.blocked.example")
	requireNXDOMAIN(t, err)
}

func TestDNSStaticAndDynamicAllowlistUnion(t *testing.T) {
	upstream := &mockdns.Resolver{
		Zones: map[string]mockdns.Zone{
			"static.example.com.": {A: []string{"1.1.1.1"}},
			"trusted.org.":        {A: []string{"2.2.2.2"}},
			"blocked.com.":        {A: []string{"3.3.3.3"}},
		},
	}
	obs := filter.NewFilterObserver(0)
	obs.AddAllowlistDomain("trusted.org")
	static := []*regexp.Regexp{regexp.MustCompile(`^.*\.example\.com$`)}

	nameserver, cleanup, err := startDNSServerWithObserver(upstream, static, obs)
	require.NoError(t, err)
	defer cleanup()
	time.Sleep(100 * time.Millisecond)
	r := testResolver(nameserver)

	_, err = r.LookupHost(context.Background(), "static.example.com")
	require.NoError(t, err)
	_, err = r.LookupHost(context.Background(), "trusted.org")
	require.NoError(t, err)
	_, err = r.LookupHost(context.Background(), "blocked.com")
	requireNXDOMAIN(t, err)
}

func TestDNSOutboundAllowLocalZoneNotAffected(t *testing.T) {
	upstream := &mockdns.Resolver{
		Zones: map[string]mockdns.Zone{},
	}

	allowlist := []*regexp.Regexp{
		regexp.MustCompile(`^only-this\.com$`),
	}

	// Create a server with a local zone that would NOT match the allowlist.
	server, err := NewWithUpstreamResolver(nil, nil, []types.Zone{
		{
			Name:      "internal.",
			DefaultIP: net.ParseIP("192.168.1.1"),
		},
	}, upstream, allowlist, nil)
	require.NoError(t, err)

	// Query for a domain in the local zone.
	m := &dns.Msg{
		Question: []dns.Question{{
			Name:   "anything.internal.",
			Qtype:  dns.TypeA,
			Qclass: dns.ClassINET,
		}},
	}
	m.SetReply(m)
	server.handler.addAnswers(m)

	// Local zone should still resolve (addLocalAnswers handles it before allowlist check).
	require.NotEqual(t, dns.RcodeNameError, m.Rcode, "local zone query should not be blocked by outboundAllow")
	require.NotEmpty(t, m.Answer, "local zone should return an answer")
}

// A domain block applies to local-zone names too: they are refused with
// NXDOMAIN and recorded, while other local names still resolve.
func TestDNSDomainBlockAppliesToLocalZone(t *testing.T) {
	obs := filter.NewFilterObserver(0)
	obs.AddDomainBlocklistEntry("api.corp.internal", "test")
	server, err := NewWithUpstreamResolver(nil, nil, []types.Zone{{
		Name:      "corp.internal.",
		DefaultIP: net.ParseIP("192.168.1.1"),
	}}, &mockdns.Resolver{Zones: map[string]mockdns.Zone{}}, nil, obs)
	require.NoError(t, err)

	query := func(name string) *dns.Msg {
		m := &dns.Msg{Question: []dns.Question{{Name: name, Qtype: dns.TypeA, Qclass: dns.ClassINET}}}
		m.SetReply(m)
		server.handler.addAnswers(m)
		return m
	}

	blocked := query("api.corp.internal.")
	require.Equal(t, dns.RcodeNameError, blocked.Rcode)
	require.Empty(t, blocked.Answer)
	records := obs.GetDNSQueries("blocked")
	require.Len(t, records, 1)
	require.Equal(t, "api.corp.internal", records[0].Domain)

	other := query("www.corp.internal.")
	require.Equal(t, dns.RcodeSuccess, other.Rcode)
	require.NotEmpty(t, other.Answer)
}

func TestDNSOutboundAllowCaseNormalization(t *testing.T) {
	upstream := &mockdns.Resolver{
		Zones: map[string]mockdns.Zone{
			"allowed.example.com.": {
				A: []string{"1.2.3.4"},
			},
		},
	}

	// Lowercase allowlist pattern.
	allowlist := []*regexp.Regexp{
		regexp.MustCompile(`^allowed\.example\.com$`),
	}

	server, err := NewWithUpstreamResolver(nil, nil, nil, upstream, allowlist, nil)
	require.NoError(t, err)

	// Simulate a mixed-case DNS query — the handler should normalize to lowercase
	// before checking the allowlist.
	m := &dns.Msg{
		Question: []dns.Question{{
			Name:   "Allowed.Example.COM.",
			Qtype:  dns.TypeA,
			Qclass: dns.ClassINET,
		}},
	}
	m.SetReply(m)
	server.handler.addAnswers(m)

	require.NotEqual(t, dns.RcodeNameError, m.Rcode,
		"mixed-case query should match lowercase allowlist after normalization")
}

func startDNSServer(upstream upstreamResolver, outboundAllow []*regexp.Regexp) (string, func(), error) {
	return startDNSServerWithObserver(upstream, outboundAllow, nil)
}

func startDNSServerWithObserver(upstream upstreamResolver, outboundAllow []*regexp.Regexp, observer *filter.FilterObserver) (string, func(), error) {
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:5354")
	if err != nil {
		return "", nil, err
	}

	tcpLn, err := net.Listen("tcp", "127.0.0.1:5354")
	if err != nil {
		return "", nil, err
	}

	server, err := NewWithUpstreamResolver(udpConn, tcpLn, nil, upstream, outboundAllow, observer)
	if err != nil {
		return "", nil, err
	}

	go func() {
		if err := server.Serve(); err != nil {
			log.Errorf("serve UDP error: %T %s", err, err)
		}
	}()
	go func() {
		if err := server.ServeTCP(); err != nil {
			log.Errorf("serve TCP error: %T %s", err, err)
		}
	}()
	return "127.0.0.1:5354", func() {
		udpConn.Close()
		tcpLn.Close()
	}, nil
}

var _ = ginkgo.Describe("dns answer observer", func() {
	type observation struct {
		name string
		ips  []string
	}
	var (
		server *Server
		seen   []observation
	)

	ginkgo.BeforeEach(func() {
		upstream := &mockdns.Resolver{
			Zones: map[string]mockdns.Zone{
				"allowed.example.": {
					A:    []string{"192.0.2.10", "192.0.2.11"},
					AAAA: []string{"2001:db8::10"},
				},
			},
		}
		var err error
		server, err = NewWithUpstreamResolver(nil, nil, []types.Zone{}, upstream, nil, nil)
		gomega.Expect(err).ToNot(gomega.HaveOccurred())
		seen = nil
		server.SetAnswerObserver(func(name string, ips []net.IP) {
			o := observation{name: name}
			for _, ip := range ips {
				o.ips = append(o.ips, ip.String())
			}
			seen = append(seen, o)
		})
	})

	query := func(name string, qtype uint16) *dns.Msg {
		m := new(dns.Msg)
		m.SetQuestion(name, qtype)
		server.handler.addAnswers(m)
		return m
	}

	ginkgo.It("reports every IPv4 address of an upstream A answer", func() {
		m := query("allowed.example.", dns.TypeA)
		gomega.Expect(m.Answer).To(gomega.HaveLen(2))
		gomega.Expect(seen).To(gomega.Equal([]observation{
			{name: "allowed.example", ips: []string{"192.0.2.10", "192.0.2.11"}},
		}))
	})

	ginkgo.It("reports every IPv6 address of an upstream AAAA answer", func() {
		m := query("allowed.example.", dns.TypeAAAA)
		gomega.Expect(m.Answer).To(gomega.HaveLen(1))
		gomega.Expect(seen).To(gomega.Equal([]observation{
			{name: "allowed.example", ips: []string{"2001:db8::10"}},
		}))
	})

	ginkgo.It("reports nothing for a name that does not resolve", func() {
		m := query("missing.example.", dns.TypeA)
		gomega.Expect(m.Rcode).To(gomega.Equal(dns.RcodeNameError))
		gomega.Expect(seen).To(gomega.BeEmpty())
	})

	// The filter observer keeps its own record of answers (for the domain
	// blocklist and connection labels); installing an answer observer must
	// not replace it. The filter observer stores the name lowercased, the
	// answer observer gets it as the guest asked.
	ginkgo.It("reports answers to both the filter observer and the answer observer", func() {
		upstream := &mockdns.Resolver{
			Zones: map[string]mockdns.Zone{
				"mixed.example.": {A: []string{"192.0.2.20"}},
			},
		}
		observer := filter.NewFilterObserver(100)
		withObserver, err := NewWithUpstreamResolver(nil, nil, []types.Zone{}, upstream, nil, observer)
		gomega.Expect(err).ToNot(gomega.HaveOccurred())
		var names []string
		withObserver.SetAnswerObserver(func(name string, _ []net.IP) {
			names = append(names, name)
		})

		r := new(dns.Msg)
		r.SetQuestion("Mixed.Example.", dns.TypeA)
		m := withObserver.handler.respond(r, dns.MaxMsgSize)

		gomega.Expect(m.Answer).To(gomega.HaveLen(1))
		gomega.Expect(names).To(gomega.Equal([]string{"Mixed.Example"}))
		gomega.Expect(observer.LookupDomain("192.0.2.20")).To(gomega.Equal("mixed.example"))
	})
})

var _ = ginkgo.Describe("filter observer recording", func() {
	ginkgo.It("records an allowed query once even when the upstream lookup fails", func() {
		observer := filter.NewFilterObserver(100)
		server, err := NewWithUpstreamResolver(nil, nil, []types.Zone{}, &failingResolver{err: errors.New("timeout")}, nil, observer)
		gomega.Expect(err).ToNot(gomega.HaveOccurred())
		for _, qtype := range []uint16{dns.TypeA, dns.TypeTXT} {
			m := new(dns.Msg)
			m.SetQuestion("Fails.Example.", qtype)
			server.handler.addAnswers(m)
		}

		queries := observer.GetDNSQueries("allowed")
		gomega.Expect(queries).To(gomega.HaveLen(1))
		gomega.Expect(queries[0].Domain).To(gomega.Equal("fails.example"))
		gomega.Expect(queries[0].Count).To(gomega.Equal(int64(2)))
	})

	ginkgo.It("records a successful query once", func() {
		observer := filter.NewFilterObserver(100)
		upstream := &addressOnlyResolver{ips: []net.IPAddr{{IP: net.ParseIP("203.0.113.7")}}}
		server, err := NewWithUpstreamResolver(nil, nil, []types.Zone{}, upstream, nil, observer)
		gomega.Expect(err).ToNot(gomega.HaveOccurred())
		m := new(dns.Msg)
		m.SetQuestion("ok.example.", dns.TypeA)
		server.handler.addAnswers(m)

		queries := observer.GetDNSQueries("allowed")
		gomega.Expect(queries).To(gomega.HaveLen(1))
		gomega.Expect(queries[0].Count).To(gomega.Equal(int64(1)))
	})
})

// Local zone answers are real answers the guest connects to, so the
// filter observer must learn them too: otherwise a TLS connection to a
// local name fails the SNI check and a domain block on it never applies.
// The embedder's answer observer only sees upstream answers.
var _ = ginkgo.Describe("local zone answers", func() {
	ginkgo.It("records them in the filter observer only", func() {
		observer := filter.NewFilterObserver(100)
		zones := []types.Zone{{
			Name:    "corp.internal.",
			Records: []types.Record{{Name: "api", IP: net.ParseIP("10.20.30.40")}},
		}}
		server, err := NewWithUpstreamResolver(nil, nil, zones, &failingResolver{err: errors.New("unused")}, nil, observer)
		gomega.Expect(err).ToNot(gomega.HaveOccurred())
		called := false
		server.SetAnswerObserver(func(string, []net.IP) { called = true })

		r := new(dns.Msg)
		r.SetQuestion("API.corp.internal.", dns.TypeA)
		m := server.handler.respond(r, dns.MaxMsgSize)

		gomega.Expect(m.Answer).To(gomega.HaveLen(1))
		gomega.Expect(observer.ResolvedTo("api.corp.internal", "10.20.30.40")).To(gomega.BeTrue())
		gomega.Expect(observer.LookupDomain("10.20.30.40")).To(gomega.Equal("api.corp.internal"))
		gomega.Expect(called).To(gomega.BeFalse())
	})
})

var _ = ginkgo.Describe("recorded answers", func() {
	// A local record with an IPv6 address has no A form. Answering an A
	// query with it sent 0.0.0.0, and the observer recorded an address the
	// guest never received; the name gets no A answer instead.
	ginkgo.It("does not answer or record an IPv6 local record for an A query", func() {
		observer := filter.NewFilterObserver(100)
		zones := []types.Zone{{
			Name:    "corp.internal.",
			Records: []types.Record{{Name: "v6", IP: net.ParseIP("fd00::1")}},
		}}
		server, err := NewWithUpstreamResolver(nil, nil, zones, &failingResolver{err: errors.New("unused")}, nil, observer)
		gomega.Expect(err).ToNot(gomega.HaveOccurred())

		r := new(dns.Msg)
		r.SetQuestion("v6.corp.internal.", dns.TypeA)
		m := server.handler.respond(r, dns.MaxMsgSize)

		gomega.Expect(m.Rcode).To(gomega.Equal(dns.RcodeSuccess))
		gomega.Expect(m.Answer).To(gomega.BeEmpty())
		gomega.Expect(observer.LookupDomain("fd00::1")).To(gomega.BeEmpty())
	})

	// Only addresses that reach the guest are recorded: a UDP reply without
	// EDNS0 is truncated to 512 bytes, and the addresses cut from it must
	// not pass the SNI check without a host lookup.
	ginkgo.It("records only the addresses left after truncation", func() {
		var addrs []string
		for i := 1; i <= 40; i++ {
			addrs = append(addrs, fmt.Sprintf("2001:db8::%x", i))
		}
		upstream := &mockdns.Resolver{
			Zones: map[string]mockdns.Zone{"many.example.": {AAAA: addrs}},
		}
		observer := filter.NewFilterObserver(100)
		server, err := NewWithUpstreamResolver(nil, nil, []types.Zone{}, upstream, nil, observer)
		gomega.Expect(err).ToNot(gomega.HaveOccurred())

		r := new(dns.Msg)
		r.SetQuestion("many.example.", dns.TypeAAAA)
		m := server.handler.respond(r, dns.MinMsgSize)

		gomega.Expect(m.Truncated).To(gomega.BeTrue())
		gomega.Expect(m.Answer).NotTo(gomega.BeEmpty())
		gomega.Expect(len(m.Answer)).To(gomega.BeNumerically("<", len(addrs)))
		sent := map[string]bool{}
		for _, rr := range m.Answer {
			sent[rr.(*dns.AAAA).AAAA.String()] = true
		}
		for _, a := range addrs {
			gomega.Expect(observer.ResolvedTo("many.example", net.ParseIP(a).String())).To(gomega.Equal(sent[net.ParseIP(a).String()]), a)
		}
	})
})

// requireNXDOMAIN checks that a lookup failed because the name does not
// exist (NXDOMAIN), not for another reason such as SERVFAIL.
func requireNXDOMAIN(t *testing.T, err error, msgAndArgs ...interface{}) {
	t.Helper()
	var dnsErr *net.DNSError
	require.ErrorAs(t, err, &dnsErr, msgAndArgs...)
	require.True(t, dnsErr.IsNotFound, append([]interface{}{"want NXDOMAIN, got %v"}, err)...)
}

// A/AAAA records that reach the guest through raw forwarding (an ANY query,
// for example) are reported to DNSObserver like typed answers are.
func TestDNSObserverSeesRawForwardedAddresses(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	upstreamSrv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		hdr := func(rrtype uint16) dns.RR_Header {
			return dns.RR_Header{Name: "Any.Example.", Rrtype: rrtype, Class: dns.ClassINET, Ttl: 60}
		}
		m.Answer = append(m.Answer,
			&dns.A{Hdr: hdr(dns.TypeA), A: net.ParseIP("192.0.2.20").To4()},
			&dns.AAAA{Hdr: hdr(dns.TypeAAAA), AAAA: net.ParseIP("2001:db8::20")},
			&dns.TXT{Hdr: hdr(dns.TypeTXT), Txt: []string{"not an address"}},
		)
		_ = w.WriteMsg(m)
	})}
	go func() { _ = upstreamSrv.ActivateAndServe() }()
	t.Cleanup(func() { _ = upstreamSrv.Shutdown() })

	server, err := NewWithUpstreamResolver(nil, nil, []types.Zone{}, &failingResolver{err: errors.New("unused")}, nil, nil)
	require.NoError(t, err)
	server.handler.nameservers = func() []string { return []string{pc.LocalAddr().String()} }
	var names []string
	var ips []string
	server.SetAnswerObserver(func(name string, answered []net.IP) {
		names = append(names, name)
		for _, ip := range answered {
			ips = append(ips, ip.String())
		}
	})

	m := new(dns.Msg)
	m.SetQuestion("any.example.", dns.TypeANY)
	server.handler.addAnswers(m)

	require.Len(t, m.Answer, 3)
	require.Equal(t, []string{"any.example"}, names, "one call per name, without the trailing dot")
	require.ElementsMatch(t, []string{"192.0.2.20", "2001:db8::20"}, ips)
}
