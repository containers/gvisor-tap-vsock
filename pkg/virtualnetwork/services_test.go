package virtualnetwork

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/containers/gvisor-tap-vsock/pkg/types"
	"github.com/stretchr/testify/require"
)

// The filter API reports blockAllOutbound from the configuration, so a
// deployment can check that the running gvproxy applies it.
func TestFilterStatsReportBlockAllOutbound(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		vn, err := New(&types.Configuration{
			Subnet:            "192.168.127.0/24",
			GatewayIP:         "192.168.127.1",
			GatewayMacAddress: "5a:94:ef:e4:0c:dd",
			MTU:               1500,
			BlockAllOutbound:  enabled,
		})
		require.NoError(t, err)

		srv := httptest.NewServer(vn.ServicesMux())
		resp, err := http.Get(srv.URL + "/services/filter/stats") // #nosec G107
		require.NoError(t, err)
		var stats map[string]interface{}
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&stats))
		resp.Body.Close()
		srv.Close()

		require.Equal(t, enabled, stats["block_all_outbound"], "blockAllOutbound=%v", enabled)
	}
}
