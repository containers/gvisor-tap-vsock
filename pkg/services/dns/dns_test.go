package dns

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"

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
		server, _ = New(nil, nil, []types.Zone{})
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
		})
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

	var _ = ginkgo.Describe("dns remove test", func() {
		ginkgo.It("should remove zone by name and remove records and defaultIP", func() {
			zone := types.Zone{
				Name:      "internal.",
				DefaultIP: net.ParseIP("192.168.0.1"),
				Records: []types.Record{{
					Name: "host",
					IP:   net.ParseIP("192.168.0.2"),
				}},
			}
			server, _ = New(nil, nil, []types.Zone{zone})
			gomega.Expect(server.removeZone("INTERNAL.")).To(gomega.Succeed())
			gomega.Expect(server.handler.zones).To(gomega.BeEmpty())
		})

		ginkgo.It("removeZone returns false when zone does not exist", func() {
			server, _ = New(nil, nil, []types.Zone{{
				Name:      "internal.",
				DefaultIP: net.ParseIP("192.168.0.1"),
			}})
			err := server.removeZone("other.")
			gomega.Expect(err).To(gomega.MatchError("zone not found"))
			gomega.Expect(server.handler.zones).To(gomega.HaveLen(1))
			gomega.Expect(server.handler.zones[0].Name).To(gomega.Equal("internal."))
		})

		ginkgo.It("should not affect other zones when removing one", func() {
			zone1 := types.Zone{Name: "first.", DefaultIP: net.ParseIP("192.168.0.1")}
			zone2 := types.Zone{Name: "second.", DefaultIP: net.ParseIP("192.168.0.2")}
			zone3 := types.Zone{Name: "third.", DefaultIP: net.ParseIP("192.168.0.3")}
			server, _ = New(nil, nil, []types.Zone{zone1, zone2, zone3})
			gomega.Expect(server.removeZone("second.")).To(gomega.Succeed())
			gomega.Expect(server.handler.zones).To(gomega.Equal([]types.Zone{zone1, zone3}))
		})

		ginkgo.It("removeZone returns false when zones are empty", func() {
			server, _ = New(nil, nil, []types.Zone{})
			err := server.removeZone("internal.")
			gomega.Expect(err).To(gomega.MatchError("zone not found"))
		})

		ginkgo.It("removeZone should reject removing protected zone", func() {
			protectedZone := types.Zone{
				Name:      "system.internal.",
				Protected: true,
				DefaultIP: net.ParseIP("192.168.0.1"),
			}
			server, _ = New(nil, nil, []types.Zone{protectedZone})
			err := server.removeZone("system.internal.")
			gomega.Expect(err).To(gomega.HaveOccurred())
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("cannot modify protected zone"))
			gomega.Expect(server.handler.zones).To(gomega.HaveLen(1))
		})
	})

	var _ = ginkgo.Describe("dns Mux /remove handler", func() {
		ginkgo.It("POST /remove with name removes zone and returns 200", func() {
			zone := types.Zone{
				Name:      "dynamic.internal.",
				DefaultIP: net.ParseIP("192.168.0.1"),
				Records:   []types.Record{{Name: "host", IP: net.ParseIP("192.168.0.2")}},
			}
			server, _ = New(nil, nil, []types.Zone{zone})
			body, _ := json.Marshal(types.Zone{Name: "dynamic.internal."})
			req := httptest.NewRequest(http.MethodPost, "/remove", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			server.Mux().ServeHTTP(rec, req)
			gomega.Expect(rec.Code).To(gomega.Equal(http.StatusOK))
			gomega.Expect(server.handler.zones).To(gomega.BeEmpty())
		})

		ginkgo.It("POST /remove with non-existent zone returns 404", func() {
			server, _ = New(nil, nil, []types.Zone{{
				Name:      "internal.",
				DefaultIP: net.ParseIP("192.168.0.1"),
			}})
			body, _ := json.Marshal(types.Zone{Name: "other."})
			req := httptest.NewRequest(http.MethodPost, "/remove", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			server.Mux().ServeHTTP(rec, req)
			gomega.Expect(rec.Code).To(gomega.Equal(http.StatusNotFound))
			gomega.Expect(server.handler.zones).To(gomega.HaveLen(1))
		})

		ginkgo.It("POST /remove with empty name returns 400", func() {
			server, _ = New(nil, nil, []types.Zone{})
			body, _ := json.Marshal(types.Zone{Name: ""})
			req := httptest.NewRequest(http.MethodPost, "/remove", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			server.Mux().ServeHTTP(rec, req)
			gomega.Expect(rec.Code).To(gomega.Equal(http.StatusBadRequest))
		})

		ginkgo.It("POST /remove with protected zone returns 403", func() {
			protectedZone := types.Zone{
				Name:      "system.internal.",
				Protected: true,
				DefaultIP: net.ParseIP("192.168.0.1"),
			}
			server, _ = New(nil, nil, []types.Zone{protectedZone})
			body, _ := json.Marshal(types.Zone{Name: "system.internal."})
			req := httptest.NewRequest(http.MethodPost, "/remove", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			server.Mux().ServeHTTP(rec, req)
			gomega.Expect(rec.Code).To(gomega.Equal(http.StatusForbidden))
			gomega.Expect(rec.Body.String()).To(gomega.ContainSubstring("cannot modify protected zone"))
			gomega.Expect(server.handler.zones).To(gomega.HaveLen(1))
		})

		ginkgo.It("GET /remove returns 400", func() {
			server, _ = New(nil, nil, []types.Zone{})
			req := httptest.NewRequest(http.MethodGet, "/remove", nil)
			rec := httptest.NewRecorder()
			server.Mux().ServeHTTP(rec, req)
			gomega.Expect(rec.Code).To(gomega.Equal(http.StatusBadRequest))
		})
	})

	var _ = ginkgo.Describe("dns removeRecord test", func() {
		ginkgo.It("should remove matching record from zone by name and IP", func() {
			zone := types.Zone{
				Name: "internal.",
				Records: []types.Record{
					{Name: "host1", IP: net.ParseIP("192.168.0.2")},
					{Name: "host2", IP: net.ParseIP("192.168.0.3")},
				},
			}
			server, _ = New(nil, nil, []types.Zone{zone})
			err := server.removeRecord(types.Zone{Name: "INTERNAL.", Records: []types.Record{{Name: "HOST1", IP: net.ParseIP("192.168.0.2")}}})
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(server.handler.zones).To(gomega.Equal([]types.Zone{{
				Name: "internal.",
				Records: []types.Record{
					{Name: "host2", IP: net.ParseIP("192.168.0.3")},
				},
			}}))
		})

		ginkgo.It("should remove all records matching record name when IP not specified", func() {
			zone := types.Zone{
				Name: "internal.",
				Records: []types.Record{
					{Name: "host", IP: net.ParseIP("192.168.0.2")},
					{Name: "host", IP: net.ParseIP("192.168.0.3")},
					{Name: "other", IP: net.ParseIP("192.168.0.4")},
				},
			}
			server, _ = New(nil, nil, []types.Zone{zone})
			err := server.removeRecord(types.Zone{Name: "internal.", Records: []types.Record{{Name: "host"}}})
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(server.handler.zones[0].Records).To(gomega.Equal([]types.Record{
				{Name: "other", IP: net.ParseIP("192.168.0.4")},
			}))
		})

		ginkgo.It("should remove multiple records in a single call", func() {
			zone := types.Zone{
				Name: "internal.",
				Records: []types.Record{
					{Name: "host1", IP: net.ParseIP("192.168.0.2")},
					{Name: "host2", IP: net.ParseIP("192.168.0.3")},
					{Name: "host3", IP: net.ParseIP("192.168.0.4")},
				},
			}
			server, _ = New(nil, nil, []types.Zone{zone})
			err := server.removeRecord(types.Zone{Name: "internal.", Records: []types.Record{
				{Name: "host1", IP: net.ParseIP("192.168.0.2")},
				{Name: "host3", IP: net.ParseIP("192.168.0.4")},
			}})
			gomega.Expect(err).To(gomega.BeNil())
			gomega.Expect(server.handler.zones[0].Records).To(gomega.Equal([]types.Record{
				{Name: "host2", IP: net.ParseIP("192.168.0.3")},
			}))
		})

		ginkgo.It("removeRecord returns error when zone does not exist", func() {
			server, _ = New(nil, nil, []types.Zone{{
				Name:    "internal.",
				Records: []types.Record{{Name: "host", IP: net.ParseIP("192.168.0.2")}},
			}})
			err := server.removeRecord(types.Zone{Name: "other.", Records: []types.Record{{Name: "host", IP: net.ParseIP("192.168.0.2")}}})
			gomega.Expect(err).To(gomega.MatchError("zone not found"))
			gomega.Expect(server.handler.zones[0].Records).To(gomega.HaveLen(1))
		})

		ginkgo.It("removeRecord returns error when no record matches", func() {
			zone := types.Zone{
				Name:    "internal.",
				Records: []types.Record{{Name: "host", IP: net.ParseIP("192.168.0.2")}},
			}
			server, _ = New(nil, nil, []types.Zone{zone})
			err := server.removeRecord(types.Zone{Name: "internal.", Records: []types.Record{{Name: "host", IP: net.ParseIP("192.168.0.99")}}})
			gomega.Expect(err).To(gomega.MatchError(gomega.ContainSubstring("record not found")))
			gomega.Expect(server.handler.zones[0].Records).To(gomega.HaveLen(1))
		})

		ginkgo.It("removeRecord returns error when zone name is empty", func() {
			server, _ = New(nil, nil, []types.Zone{})
			err := server.removeRecord(types.Zone{Name: "", Records: []types.Record{{Name: "host"}}})
			gomega.Expect(err).To(gomega.MatchError("name is required"))
		})

		ginkgo.It("removeRecord returns error when no records are given", func() {
			server, _ = New(nil, nil, []types.Zone{{Name: "internal.", Records: nil}})
			err := server.removeRecord(types.Zone{Name: "internal."})
			gomega.Expect(err).To(gomega.MatchError("at least one record is required"))
		})

		ginkgo.It("removeRecord returns error when record name is empty", func() {
			server, _ = New(nil, nil, []types.Zone{{Name: "internal.", Records: nil}})
			err := server.removeRecord(types.Zone{Name: "internal.", Records: []types.Record{{Name: ""}}})
			gomega.Expect(err).To(gomega.MatchError("record name is required"))
		})

		ginkgo.It("removeRecord should not remove any records when some don't exist (atomic)", func() {
			zone := types.Zone{
				Name: "internal.",
				Records: []types.Record{
					{Name: "host1", IP: net.ParseIP("192.168.0.2")},
					{Name: "host2", IP: net.ParseIP("192.168.0.3")},
					{Name: "host3", IP: net.ParseIP("192.168.0.4")},
				},
			}
			server, _ = New(nil, nil, []types.Zone{zone})
			// Try to remove host1 (exists) and host99 (doesn't exist)
			err := server.removeRecord(types.Zone{Name: "internal.", Records: []types.Record{
				{Name: "host1", IP: net.ParseIP("192.168.0.2")},
				{Name: "host99", IP: net.ParseIP("192.168.0.99")},
			}})
			// Should error
			gomega.Expect(err).To(gomega.MatchError(gomega.ContainSubstring("record not found")))
			gomega.Expect(err).To(gomega.MatchError(gomega.ContainSubstring("host99")))
			// host1 should NOT have been removed (all-or-nothing)
			gomega.Expect(server.handler.zones[0].Records).To(gomega.HaveLen(3))
			gomega.Expect(server.handler.zones[0].Records).To(gomega.Equal([]types.Record{
				{Name: "host1", IP: net.ParseIP("192.168.0.2")},
				{Name: "host2", IP: net.ParseIP("192.168.0.3")},
				{Name: "host3", IP: net.ParseIP("192.168.0.4")},
			}))
		})

		ginkgo.It("removeRecord should reject removing records from protected zone", func() {
			protectedZone := types.Zone{
				Name:      "system.internal.",
				Protected: true,
				Records: []types.Record{
					{Name: "host1", IP: net.ParseIP("192.168.0.2")},
					{Name: "host2", IP: net.ParseIP("192.168.0.3")},
				},
			}
			server, _ = New(nil, nil, []types.Zone{protectedZone})
			err := server.removeRecord(types.Zone{Name: "system.internal.", Records: []types.Record{{Name: "host1", IP: net.ParseIP("192.168.0.2")}}})
			gomega.Expect(err).To(gomega.HaveOccurred())
			gomega.Expect(err.Error()).To(gomega.ContainSubstring("cannot modify protected zone"))
			gomega.Expect(server.handler.zones[0].Records).To(gomega.HaveLen(2))
		})
	})

	var _ = ginkgo.Describe("dns Mux /remove/record handler", func() {
		ginkgo.It("POST /remove/record with name and record removes record and returns 200", func() {
			zone := types.Zone{
				Name: "internal.",
				Records: []types.Record{
					{Name: "host", IP: net.ParseIP("192.168.0.2")},
					{Name: "gateway", IP: net.ParseIP("192.168.0.1")},
				},
			}
			server, _ = New(nil, nil, []types.Zone{zone})
			body, _ := json.Marshal(types.Zone{
				Name:    "internal.",
				Records: []types.Record{{Name: "host", IP: net.ParseIP("192.168.0.2")}},
			})
			req := httptest.NewRequest(http.MethodPost, "/remove/record", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			server.Mux().ServeHTTP(rec, req)
			gomega.Expect(rec.Code).To(gomega.Equal(http.StatusOK))
			gomega.Expect(server.handler.zones[0].Records).To(gomega.Equal([]types.Record{
				{Name: "gateway", IP: net.ParseIP("192.168.0.1")},
			}))
		})

		ginkgo.It("POST /remove/record with non-existent zone returns 404", func() {
			server, _ = New(nil, nil, []types.Zone{{
				Name:    "internal.",
				Records: []types.Record{{Name: "host", IP: net.ParseIP("192.168.0.2")}},
			}})
			body, _ := json.Marshal(types.Zone{
				Name:    "other.",
				Records: []types.Record{{Name: "host", IP: net.ParseIP("192.168.0.2")}},
			})
			req := httptest.NewRequest(http.MethodPost, "/remove/record", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			server.Mux().ServeHTTP(rec, req)
			gomega.Expect(rec.Code).To(gomega.Equal(http.StatusNotFound))
			gomega.Expect(rec.Body.String()).To(gomega.ContainSubstring("zone not found"))
		})

		ginkgo.It("POST /remove/record with non-existent record returns 404", func() {
			server, _ = New(nil, nil, []types.Zone{{
				Name:    "internal.",
				Records: []types.Record{{Name: "host", IP: net.ParseIP("192.168.0.2")}},
			}})
			body, _ := json.Marshal(types.Zone{
				Name:    "internal.",
				Records: []types.Record{{Name: "missing", IP: net.ParseIP("192.168.0.99")}},
			})
			req := httptest.NewRequest(http.MethodPost, "/remove/record", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			server.Mux().ServeHTTP(rec, req)
			gomega.Expect(rec.Code).To(gomega.Equal(http.StatusNotFound))
			gomega.Expect(rec.Body.String()).To(gomega.ContainSubstring("record not found"))
		})

		ginkgo.It("POST /remove/record with empty zone name returns 400", func() {
			server, _ = New(nil, nil, []types.Zone{})
			body, _ := json.Marshal(types.Zone{Name: "", Records: []types.Record{{Name: "host"}}})
			req := httptest.NewRequest(http.MethodPost, "/remove/record", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			server.Mux().ServeHTTP(rec, req)
			gomega.Expect(rec.Code).To(gomega.Equal(http.StatusBadRequest))
		})

		ginkgo.It("POST /remove/record with empty record name returns 400", func() {
			server, _ = New(nil, nil, []types.Zone{})
			body, _ := json.Marshal(types.Zone{Name: "internal.", Records: []types.Record{{Name: ""}}})
			req := httptest.NewRequest(http.MethodPost, "/remove/record", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			server.Mux().ServeHTTP(rec, req)
			gomega.Expect(rec.Code).To(gomega.Equal(http.StatusBadRequest))
		})

		ginkgo.It("POST /remove/record with protected zone returns 403", func() {
			protectedZone := types.Zone{
				Name:      "system.internal.",
				Protected: true,
				Records: []types.Record{
					{Name: "host", IP: net.ParseIP("192.168.0.2")},
				},
			}
			server, _ = New(nil, nil, []types.Zone{protectedZone})
			body, _ := json.Marshal(types.Zone{
				Name:    "system.internal.",
				Records: []types.Record{{Name: "host", IP: net.ParseIP("192.168.0.2")}},
			})
			req := httptest.NewRequest(http.MethodPost, "/remove/record", bytes.NewReader(body))
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			server.Mux().ServeHTTP(rec, req)
			gomega.Expect(rec.Code).To(gomega.Equal(http.StatusForbidden))
			gomega.Expect(rec.Body.String()).To(gomega.ContainSubstring("cannot modify protected zone"))
			gomega.Expect(server.handler.zones[0].Records).To(gomega.HaveLen(1))
		})

		ginkgo.It("GET /remove/record returns 400", func() {
			server, _ = New(nil, nil, []types.Zone{})
			req := httptest.NewRequest(http.MethodGet, "/remove/record", nil)
			rec := httptest.NewRecorder()
			server.Mux().ServeHTTP(rec, req)
			gomega.Expect(rec.Code).To(gomega.Equal(http.StatusBadRequest))
		})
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
		})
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
		})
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

		nameserver, cleanup, err = startDNSServer(upstream)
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
		server, err = NewWithUpstreamResolver(nil, nil, []types.Zone{}, upstream)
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
		server, newErr := NewWithUpstreamResolver(nil, nil, []types.Zone{}, &failingResolver{err: err})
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
		server, err := NewWithUpstreamResolver(nil, nil, []types.Zone{}, upstream)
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

	nameserver, cleanup, err := startDNSServer(upstream)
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

func startDNSServer(upstream upstreamResolver) (string, func(), error) {
	udpConn, err := net.ListenPacket("udp", "127.0.0.1:5354")
	if err != nil {
		return "", nil, err
	}

	tcpLn, err := net.Listen("tcp", "127.0.0.1:5354")
	if err != nil {
		return "", nil, err
	}

	server, err := NewWithUpstreamResolver(udpConn, tcpLn, nil, upstream)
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
