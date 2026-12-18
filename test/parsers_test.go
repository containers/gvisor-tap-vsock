package e2e

import (
	"fmt"
	"strings"
	"testing"
)

// digOutput returns the output of `dig +noall +comments +stats` for one query.
func digOutput(status string, answers, msec int) string {
	return fmt.Sprintf(`;; Got answer:
;; ->>HEADER<<- opcode: QUERY, status: %s, id: 53070
;; flags: qr rd ra; QUERY: 1, ANSWER: %d, AUTHORITY: 0, ADDITIONAL: 1

;; OPT PSEUDOSECTION:
; EDNS: version: 0, flags:; udp: 1232
;; Query time: %d msec
;; SERVER: 192.168.127.1#53(192.168.127.1) (UDP)
;; MSG SIZE  rcvd: 71

`, status, answers, msec)
}

func TestParseDNSQueryTimes(t *testing.T) {
	times, err := ParseDNSQueryTimes(digOutput("NOERROR", 1, 2)+digOutput("NOERROR", 2, 4), 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(times.Times) != 2 || times.Times[0] != 2 || times.Times[1] != 4 || times.Avg != 3 {
		t.Fatalf("unexpected result %+v", times)
	}
}

func TestParseDNSQueryTimesErrors(t *testing.T) {
	timeout := ";; connection timed out; no servers could be reached\n"
	for _, tc := range []struct {
		name, output string
		expected     int
		err          string
	}{
		{"nxdomain", digOutput("NOERROR", 1, 2) + digOutput("NXDOMAIN", 0, 3), 2, "query 2: DNS response status NXDOMAIN"},
		{"servfail", digOutput("SERVFAIL", 0, 3), 1, "query 1: DNS response status SERVFAIL"},
		{"no answer", digOutput("NOERROR", 0, 3), 1, "query 1: DNS response has no answer"},
		{"no header", ";; Query time: 3 msec\n", 1, "query 1: no response header"},
		{"timeout", digOutput("NOERROR", 1, 2) + timeout, 2, "expected 2 query times in dig output, found 1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseDNSQueryTimes(tc.output, tc.expected)
			if err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Fatalf("expected error containing %q, got %v", tc.err, err)
			}
		})
	}
}
