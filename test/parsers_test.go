package e2e

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

// digAnswer is what `dig +noall +comments +stats` prints for one query.
func digAnswer(status string, ms int) string {
	return fmt.Sprintf(";; Got answer:\n"+
		";; ->>HEADER<<- opcode: QUERY, status: %s, id: 4242\n"+
		";; flags: qr rd ra; QUERY: 1, ANSWER: 1, AUTHORITY: 0, ADDITIONAL: 0\n\n"+
		";; Query time: %d msec\n"+
		";; SERVER: 192.168.127.1#53(192.168.127.1) (UDP)\n"+
		";; MSG SIZE  rcvd: 62\n\n", status, ms)
}

func TestParseDNSQueryTimes(t *testing.T) {
	out := digAnswer("NOERROR", 2) + digAnswer("NOERROR", 4)
	times, err := ParseDNSQueryTimes(out, 2)
	require.NoError(t, err)
	require.Equal(t, []int{2, 4}, times.Times)
	require.InDelta(t, 3, times.Avg, 0.001)
}

// A failed lookup still prints a query time, so it must be rejected by its
// status rather than counted as a latency sample.
func TestParseDNSQueryTimes_RejectsUnsuccessfulStatus(t *testing.T) {
	for _, status := range []string{"NXDOMAIN", "SERVFAIL", "REFUSED"} {
		out := digAnswer("NOERROR", 2) + digAnswer(status, 3)
		_, err := ParseDNSQueryTimes(out, 2)
		require.ErrorContains(t, err, status)
	}
}

// A query that timed out prints no answer at all; the run must not pass
// with fewer samples than queries.
func TestParseDNSQueryTimes_RejectsMissingSamples(t *testing.T) {
	out := digAnswer("NOERROR", 2) +
		";; communications error to 192.168.127.1#53: timed out\n" +
		";; no servers could be reached\n"
	_, err := ParseDNSQueryTimes(out, 2)
	require.ErrorContains(t, err, "1 of 2")
}
