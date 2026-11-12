package filter

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestRecordDNS_StatusFollowsLatestQuery(t *testing.T) {
	obs := NewFilterObserver(100)
	obs.RecordDNS("example.com", true)
	obs.RecordDNS("example.com", false)

	blocked := obs.GetDNSQueries("blocked")
	require.Len(t, blocked, 1)
	require.Equal(t, int64(2), blocked[0].Count)
	require.Empty(t, obs.GetDNSQueries("allowed"))

	obs.RecordDNS("example.com", true)
	require.Empty(t, obs.GetDNSQueries("blocked"))
}

func TestDomainRules_AreCaseInsensitiveAndIgnoreTrailingDot(t *testing.T) {
	obs := NewFilterObserver(100)
	obs.AddAllowlistDomain("Example.COM.")
	require.True(t, obs.MatchesDynamicAllowlist("www.example.com"))
	require.True(t, obs.RemoveAllowlistDomain("example.com"))

	obs.RecordDNSResolution("blocked.example", []string{"203.0.113.7"})
	obs.AddDomainBlocklistEntry("BLOCKED.Example.", "test")
	require.True(t, obs.IsBlocked("tcp", "203.0.113.7", 80))
	require.True(t, obs.RemoveDomainBlocklistEntry("blocked.example"))
	require.False(t, obs.IsBlocked("tcp", "203.0.113.7", 80))
}

func TestDomainRules_EmptyNameIsIgnored(t *testing.T) {
	obs := NewFilterObserver(100)
	obs.AddAllowlistDomain(".")
	obs.AddDomainBlocklistEntry(" ", "")
	require.Empty(t, obs.GetAllowlistDomains())
	require.Empty(t, obs.GetDomainBlocklistEntries())
	require.False(t, obs.AllowlistEnforced())
}

func TestHTTP_DomainRulesNormalizedAndEmptyRejected(t *testing.T) {
	obs, srv := newTestServer(t)

	resp := doRequest(t, http.MethodPost, srv.URL+"/allowlist", `{"domain":"Example.COM."}`)
	resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.True(t, obs.MatchesDynamicAllowlist("example.com"))

	for _, path := range []string{"/allowlist", "/blocklist"} {
		resp = doRequest(t, http.MethodPost, srv.URL+path, `{"domain":"."}`)
		resp.Body.Close()
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, path)
	}
}

func TestIsBlocked_DomainBlockSurvivesAliasOnSameIP(t *testing.T) {
	obs := NewFilterObserver(100)
	obs.RecordDNSResolution("blocked.example", []string{"203.0.113.7"})
	obs.AddDomainBlocklistEntry("blocked.example", "test")
	require.True(t, obs.IsBlocked("tcp", "203.0.113.7", 80))

	obs.RecordDNSResolution("alias.example", []string{"203.0.113.7"})
	require.True(t, obs.IsBlocked("tcp", "203.0.113.7", 80))
	// The display name is still the last one answered.
	require.Equal(t, "alias.example", obs.LookupDomain("203.0.113.7"))
}

func TestIsBlocked_NamesPerIPAreCapped(t *testing.T) {
	obs := NewFilterObserver(100)
	obs.RecordDNSResolution("first.example", []string{"203.0.113.7"})
	for i := 0; i < maxNamesPerIP; i++ {
		obs.RecordDNSResolution(fmt.Sprintf("n%d.example", i), []string{"203.0.113.7"})
	}
	obs.mu.RLock()
	n := len(obs.dnsCache["203.0.113.7"].names)
	obs.mu.RUnlock()
	require.Equal(t, maxNamesPerIP, n)
}

func TestGetters_ReturnSnapshots(t *testing.T) {
	obs := NewFilterObserver(100)
	obs.RecordConnection("tcp", "203.0.113.7", 443, "", true)
	obs.RecordDNS("example.com", true)

	conns := obs.GetConnections("")
	dns := obs.GetDNSQueries("")
	obs.RecordConnection("tcp", "203.0.113.7", 443, "", false)
	obs.RecordDNS("example.com", false)

	require.Equal(t, "allowed", conns[0].Status)
	require.Equal(t, int64(1), conns[0].Count)
	require.Equal(t, "allowed", dns[0].Status)
	require.Equal(t, int64(1), dns[0].Count)
}

func TestBlocklist_IPIsCanonicalized(t *testing.T) {
	obs := NewFilterObserver(100)
	obs.AddBlocklistEntry("tcp", "2001:DB8:0:0::1", 443, "")
	require.True(t, obs.IsBlocked("tcp", "2001:db8::1", 443))
	require.True(t, obs.RemoveBlocklistEntry("tcp", "2001:0db8::0001", 443))
}

func TestHTTP_BlocklistRejectsInvalidIP(t *testing.T) {
	obs, srv := newTestServer(t)
	for _, method := range []string{http.MethodPost, http.MethodDelete} {
		resp := doRequest(t, method, srv.URL+"/blocklist", `{"protocol":"tcp","ip":"not-an-ip","port":443}`)
		resp.Body.Close()
		require.Equal(t, http.StatusBadRequest, resp.StatusCode, method)
	}
	require.Empty(t, obs.GetBlocklistEntries())
}
