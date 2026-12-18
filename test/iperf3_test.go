package e2e

import (
	"strings"
	"testing"
)

func TestParseIperf3JSON(t *testing.T) {
	result, err := ParseIperf3JSON([]byte(`{"end": {
		"sum": {"bits_per_second": 1000, "lost_percent": 20, "sender": true},
		"sum_sent": {"bits_per_second": 1000, "lost_percent": 20, "sender": true},
		"sum_received": {"bits_per_second": 800, "lost_percent": 20, "sender": true}}}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := result.End.SumSent.BitsPerSecond; got != 1000 {
		t.Errorf("sent = %v, want 1000", got)
	}
	if got := result.End.SumReceived.BitsPerSecond; got != 800 {
		t.Errorf("received = %v, want 800", got)
	}
	if got := result.End.SumReceived.LostPercent; got != 20 {
		t.Errorf("lost = %v, want 20", got)
	}
}

func TestParseIperf3JSONErrors(t *testing.T) {
	tests := []struct {
		name    string
		json    string
		wantErr string
	}{
		{
			name:    "no summary",
			json:    `{"start": {}, "end": {}}`,
			wantErr: "no throughput summary",
		},
		{
			// before 3.11, UDP results only have "sum", which holds the
			// sender's rate whatever the receiver got
			name: "UDP from iperf3 older than 3.11",
			json: `{"end": {
				"sum": {"bits_per_second": 1000, "lost_percent": 0, "sender": true}}}`,
			wantErr: "too old",
		},
		{
			name: "no data sent",
			json: `{"end": {
				"sum_sent": {"bits_per_second": 0, "sender": true},
				"sum_received": {"bits_per_second": 0, "sender": true}}}`,
			wantErr: "no data sent",
		},
		{
			name: "TCP, no data received",
			json: `{"end": {
				"sum_sent": {"bits_per_second": 1000, "sender": true},
				"sum_received": {"bits_per_second": 0, "sender": true}}}`,
			wantErr: "no data received",
		},
		{
			// nothing arrived: no sequence gaps were seen, so no loss either
			name: "UDP, no datagram received",
			json: `{"end": {
				"sum": {"bits_per_second": 1000, "lost_percent": 0, "sender": true},
				"sum_sent": {"bits_per_second": 1000, "lost_percent": 0, "sender": true},
				"sum_received": {"bits_per_second": 0, "lost_percent": 0, "sender": false}}}`,
			wantErr: "no data received",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseIperf3JSON([]byte(tt.json))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("ParseIperf3JSON() error = %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}
