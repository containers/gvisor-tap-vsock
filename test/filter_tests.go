package e2e

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/onsi/ginkgo/v2"
	"github.com/onsi/gomega"
)

type FilterTestProps struct {
	SSHExec func(cmd ...string) ([]byte, error)
	// ServicesSock returns the path of the gvproxy services socket. It is a
	// function as the path is only known once BeforeSuite has run.
	ServicesSock func() string
}

// filterRequestTimeout bounds every filter API request, cleanup included, so
// a gvproxy that accepts a request but never answers fails the spec instead
// of hanging the suite.
const filterRequestTimeout = 30 * time.Second

func filterHTTPClient(sock string) *http.Client {
	return &http.Client{
		Timeout: filterRequestTimeout,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var dialer net.Dialer
				return dialer.DialContext(ctx, "unix", sock)
			},
		},
	}
}

func filterGet(client *http.Client, path string) (map[string]interface{}, error) {
	resp, err := client.Get("http://host" + path) // #nosec G107
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var result map[string]interface{}
	err = json.NewDecoder(resp.Body).Decode(&result)
	return result, err
}

func filterDoRequest(client *http.Client, method, path, body string) (*http.Response, error) {
	req, err := http.NewRequest(method, "http://host"+path, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return client.Do(req)
}

func FilterAPITests(props FilterTestProps) {
	var client *http.Client

	ginkgo.BeforeEach(func() {
		client = filterHTTPClient(props.ServicesSock())
	})

	ginkgo.It("should return stats from filter API", func() {
		result, err := filterGet(client, "/services/filter/stats")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(result).Should(gomega.HaveKey("total_connections"))
		gomega.Expect(result).Should(gomega.HaveKey("blocked_connections"))
		gomega.Expect(result).Should(gomega.HaveKey("allowed_connections"))
		gomega.Expect(result).Should(gomega.HaveKey("total_dns_queries"))
		gomega.Expect(result).Should(gomega.HaveKey("uptime_seconds"))
		gomega.Expect(result).Should(gomega.HaveKey("allowlist_patterns"))
		gomega.Expect(result).Should(gomega.HaveKey("blocklist_entries"))
	})

	ginkgo.It("should add and remove allowlist domains via API", func() {
		// Adding a dynamic entry turns allowlist enforcement on for the whole
		// gvproxy, which the other suites share. Register the restore before
		// the request: the entry may be added even if the response is lost
		// or an assertion below fails, and later specs would then lose
		// outbound connectivity.
		ginkgo.DeferCleanup(func() {
			for _, req := range []struct{ method, path, body string }{
				{http.MethodDelete, "/services/filter/allowlist", `{"domain":"test.integration.com"}`},
				{http.MethodDelete, "/services/filter/allowlist/enforcement", ""},
			} {
				if r, e := filterDoRequest(client, req.method, req.path, req.body); e == nil {
					r.Body.Close()
				}
			}
		})

		// Add domain
		resp, err := filterDoRequest(client, http.MethodPost, "/services/filter/allowlist",
			`{"domain":"test.integration.com"}`)
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		defer resp.Body.Close()
		gomega.Expect(resp.StatusCode).Should(gomega.Equal(http.StatusOK))

		body, err := io.ReadAll(resp.Body)
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		var addResult map[string]interface{}
		gomega.Expect(json.Unmarshal(body, &addResult)).Should(gomega.Succeed())
		gomega.Expect(addResult["success"]).Should(gomega.BeTrue())

		// Verify it appears in GET, with enforcement on
		result, err := filterGet(client, "/services/filter/allowlist")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(result["domains"]).Should(gomega.ContainElement(
			gomega.HaveKeyWithValue("domain", "test.integration.com")))
		gomega.Expect(result["enforced"]).Should(gomega.BeTrue())

		// Remove domain
		resp2, err := filterDoRequest(client, http.MethodDelete, "/services/filter/allowlist",
			`{"domain":"test.integration.com"}`)
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		defer resp2.Body.Close()
		gomega.Expect(resp2.StatusCode).Should(gomega.Equal(http.StatusOK))

		// Removing the last entry keeps enforcement on
		result, err = filterGet(client, "/services/filter/allowlist")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(result["enforced"]).Should(gomega.BeTrue())

		// Turn enforcement off explicitly
		resp3, err := filterDoRequest(client, http.MethodDelete, "/services/filter/allowlist/enforcement", "")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		defer resp3.Body.Close()
		gomega.Expect(resp3.StatusCode).Should(gomega.Equal(http.StatusOK))

		result, err = filterGet(client, "/services/filter/allowlist")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(result["enforced"]).Should(gomega.BeFalse())
	})

	ginkgo.It("should add and remove blocklist entries via API", func() {
		// Registered before the request, so the entry is removed even if the
		// spec fails after the server added it.
		ginkgo.DeferCleanup(func() {
			if r, e := filterDoRequest(client, http.MethodDelete, "/services/filter/blocklist",
				`{"protocol":"tcp","ip":"10.99.99.99","port":9999}`); e == nil {
				r.Body.Close()
			}
		})

		// Add entry
		resp, err := filterDoRequest(client, http.MethodPost, "/services/filter/blocklist",
			`{"protocol":"tcp","ip":"10.99.99.99","port":9999,"reason":"integration test"}`)
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		defer resp.Body.Close()
		gomega.Expect(resp.StatusCode).Should(gomega.Equal(http.StatusOK))

		// Verify it appears in GET
		result, err := filterGet(client, "/services/filter/blocklist")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(result["entries"]).ShouldNot(gomega.BeNil())
		entries := result["entries"].([]interface{})
		gomega.Expect(len(entries)).Should(gomega.BeNumerically(">=", 1))

		// Remove entry
		resp2, err := filterDoRequest(client, http.MethodDelete, "/services/filter/blocklist",
			`{"protocol":"tcp","ip":"10.99.99.99","port":9999}`)
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		defer resp2.Body.Close()
		gomega.Expect(resp2.StatusCode).Should(gomega.Equal(http.StatusOK))
	})

	// The event stream runs through the services socket's request logging
	// middleware, which must let it flush. Outliving the server's write
	// timeout is covered by the filter package's unit tests, to keep this
	// spec fast.
	ginkgo.It("should stream filter events", func() {
		ctx, cancel := context.WithTimeout(context.Background(), filterRequestTimeout)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://host/services/filter/events", nil)
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		resp, err := client.Do(req)
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		defer resp.Body.Close()
		gomega.Expect(resp.StatusCode).Should(gomega.Equal(http.StatusOK))
		gomega.Expect(resp.Header.Get("Content-Type")).Should(gomega.Equal("text/event-stream"))

		eventTypes := make(chan string, 16)
		go func() {
			defer ginkgo.GinkgoRecover()
			scanner := bufio.NewScanner(resp.Body)
			for scanner.Scan() {
				if t, ok := strings.CutPrefix(scanner.Text(), "event: "); ok {
					eventTypes <- t
				}
			}
			close(eventTypes)
		}()

		ginkgo.DeferCleanup(func() {
			if r, e := filterDoRequest(client, http.MethodDelete, "/services/filter/blocklist",
				`{"protocol":"tcp","ip":"10.99.99.98","port":9998}`); e == nil {
				r.Body.Close()
			}
		})
		add, err := filterDoRequest(client, http.MethodPost, "/services/filter/blocklist",
			`{"protocol":"tcp","ip":"10.99.99.98","port":9998,"reason":"events test"}`)
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		add.Body.Close()
		gomega.Expect(add.StatusCode).Should(gomega.Equal(http.StatusOK))

		gomega.Eventually(eventTypes, "10s").Should(gomega.Receive(gomega.Equal("blocklist_updated")))
	})

	ginkgo.It("should return connections list from filter API", func() {
		result, err := filterGet(client, "/services/filter/connections")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(result).Should(gomega.HaveKey("connections"))
	})

	ginkgo.It("should return DNS queries from filter API", func() {
		result, err := filterGet(client, "/services/filter/dns/queries")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(result).Should(gomega.HaveKey("queries"))
	})

	ginkgo.It("should clear history via filter API", func() {
		resp, err := filterDoRequest(client, http.MethodDelete, "/services/filter/history", "")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		defer resp.Body.Close()
		gomega.Expect(resp.StatusCode).Should(gomega.Equal(http.StatusOK))

		body, err := io.ReadAll(resp.Body)
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		var result map[string]interface{}
		gomega.Expect(json.Unmarshal(body, &result)).Should(gomega.Succeed())
		gomega.Expect(result["success"]).Should(gomega.BeTrue())
	})
}

func FilterObservabilityTests(props FilterTestProps) {
	var client *http.Client

	ginkgo.BeforeEach(func() {
		client = filterHTTPClient(props.ServicesSock())

		// Clear history to get clean state
		resp, err := filterDoRequest(client, http.MethodDelete, "/services/filter/history", "")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		resp.Body.Close()
	})

	ginkgo.It("should record connections from VM traffic", func() {
		// Make an outbound request, which goes through the TCP forwarder.
		// Requests to the gateway's own services do not.
		out, err := props.SSHExec("curl -sS --connect-timeout 10 --max-time 30 -o /dev/null -w '%{http_code}' http://redhat.com")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(strings.TrimSpace(string(out))).ShouldNot(gomega.Or(gomega.BeEmpty(), gomega.Equal("000")))

		// History was cleared before the spec, so the record is new.
		result, err := filterGet(client, "/services/filter/connections/allowed")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(findRecord(result["connections"], func(r map[string]interface{}) bool {
			return r["protocol"] == "tcp" && r["destination_port"] == float64(80) &&
				r["domain"] == "redhat.com" && r["status"] == "allowed"
		})).Should(gomega.BeTrue(), "an allowed tcp connection to redhat.com:80 should be recorded, got %v", result["connections"])
	})

	ginkgo.It("should record DNS queries from VM traffic", func() {
		// Query a name that the gateway resolves upstream; its own names are
		// answered before the query is recorded.
		out, err := props.SSHExec("nslookup redhat.com")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred(), "nslookup failed: %s", out)

		result, err := filterGet(client, "/services/filter/dns/queries")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(findRecord(result["queries"], func(r map[string]interface{}) bool {
			count, _ := r["count"].(float64)
			return r["domain"] == "redhat.com" && r["status"] == "allowed" && count >= 1
		})).Should(gomega.BeTrue(), "an allowed query for redhat.com should be recorded, got %v", result["queries"])
	})
}

// findRecord reports whether the JSON list records has an element for which
// match returns true.
func findRecord(records interface{}, match func(map[string]interface{}) bool) bool {
	list, _ := records.([]interface{})
	for _, r := range list {
		if record, ok := r.(map[string]interface{}); ok && match(record) {
			return true
		}
	}
	return false
}

func FilterBlockingTests(props FilterTestProps) {
	ginkgo.It("should block and unblock connections by domain via REST API", func() {
		client := filterHTTPClient(props.ServicesSock())

		// Clear history for a clean starting state
		resp, err := filterDoRequest(client, http.MethodDelete, "/services/filter/history", "")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		resp.Body.Close()

		// Step 1: verify redhat.com is reachable
		out, err := props.SSHExec("curl -sS --connect-timeout 10 --max-time 30 -o /dev/null -w '%{http_code}' http://redhat.com")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred(), "redhat.com should be reachable before blocking")
		gomega.Expect(strings.TrimSpace(string(out))).ShouldNot(gomega.BeEmpty())

		// Step 2: resolve redhat.com so DNS cache is populated, and keep an
		// address: once blocked, the name no longer resolves.
		out, err = props.SSHExec("getent ahostsv4 redhat.com | awk 'NR==1 {print $1}'")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		resolvedIP := strings.TrimSpace(string(out))
		gomega.Expect(net.ParseIP(resolvedIP)).ShouldNot(gomega.BeNil(), "redhat.com should resolve to an IPv4 address: %q", resolvedIP)

		// Ensure cleanup even if the test fails midway
		ginkgo.DeferCleanup(func() {
			r, e := filterDoRequest(client, http.MethodDelete, "/services/filter/blocklist",
				`{"domain":"redhat.com"}`)
			if e == nil && r != nil {
				r.Body.Close()
			}
		})

		// Step 3: block redhat.com (automatically includes all subdomains)
		resp, err = filterDoRequest(client, http.MethodPost, "/services/filter/blocklist",
			`{"domain":"redhat.com","reason":"e2e filter test"}`)
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(resp.StatusCode).Should(gomega.Equal(http.StatusOK))
		resp.Body.Close()

		// Step 4: the name is refused, and the address resolved before the
		// block is not reachable either.
		_, err = props.SSHExec("getent hosts redhat.com")
		gomega.Expect(err).Should(gomega.HaveOccurred(), "a blocked domain should not resolve")
		_, err = props.SSHExec("curl -sS --connect-timeout 5 --max-time 15 -o /dev/null --resolve redhat.com:80:" + resolvedIP + " http://redhat.com")
		gomega.Expect(err).Should(gomega.HaveOccurred(), "curl should fail when domain is in blocklist")

		// Step 5: verify the blocked connection appears in the REST API with domain
		result, err := filterGet(client, "/services/filter/connections/blocked")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		connections := result["connections"]
		gomega.Expect(connections).ShouldNot(gomega.BeNil(), "should have blocked connections")
		connList := connections.([]interface{})

		foundBlocked := false
		for _, c := range connList {
			conn := c.(map[string]interface{})
			connDomain, _ := conn["domain"].(string)
			if connDomain == "redhat.com" {
				foundBlocked = true
				break
			}
		}
		gomega.Expect(foundBlocked).Should(gomega.BeTrue(), "blocked connection for redhat.com should appear with domain in API")

		// Step 5b: verify domain blocklist entries are visible
		result, err = filterGet(client, "/services/filter/blocklist")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		domainEntries := result["domain_entries"]
		gomega.Expect(domainEntries).ShouldNot(gomega.BeNil(), "blocklist should have domain entries")
		entryList := domainEntries.([]interface{})
		gomega.Expect(len(entryList)).Should(gomega.BeNumerically(">=", 1))
		entry := entryList[0].(map[string]interface{})
		gomega.Expect(entry["domain"]).Should(gomega.Equal("redhat.com"))

		// Step 6: remove domain from blocklist
		resp, err = filterDoRequest(client, http.MethodDelete, "/services/filter/blocklist",
			`{"domain":"redhat.com"}`)
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred())
		gomega.Expect(resp.StatusCode).Should(gomega.Equal(http.StatusOK))
		resp.Body.Close()

		// Step 7: verify redhat.com is reachable again
		out, err = props.SSHExec("curl -sS --connect-timeout 10 --max-time 30 -o /dev/null -w '%{http_code}' http://redhat.com")
		gomega.Expect(err).ShouldNot(gomega.HaveOccurred(), "curl should succeed after removing domain from blocklist")
		gomega.Expect(strings.TrimSpace(string(out))).ShouldNot(gomega.BeEmpty())
	})
}
