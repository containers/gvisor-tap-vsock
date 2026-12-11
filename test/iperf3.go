package e2e

import (
	"encoding/json"
	"fmt"
)

type Iperf3Stream struct {
	Bytes         int64   `json:"bytes"`
	BitsPerSecond float64 `json:"bits_per_second"`
	Retransmits   int     `json:"retransmits"`
	LostPackets   int     `json:"lost_packets"`
	LostPercent   float64 `json:"lost_percent"`
}

type Iperf3Result struct {
	End struct {
		SumSent     Iperf3Stream `json:"sum_sent"`
		SumReceived Iperf3Stream `json:"sum_received"`
	} `json:"end"`
}

// ParseIperf3JSON parses the JSON output of an iperf3 client. It returns an
// error when no data was sent or received: such a test says nothing about
// performance, so it must fail rather than be recorded as 0 Mbps.
func ParseIperf3JSON(data []byte) (*Iperf3Result, error) {
	var result Iperf3Result
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("failed to parse iperf3 JSON: %w", err)
	}

	// a summary is missing when its key is absent, a zero rate is a value
	var summaries struct {
		End map[string]json.RawMessage `json:"end"`
	}
	if err := json.Unmarshal(data, &summaries); err != nil {
		return nil, fmt.Errorf("failed to parse iperf3 JSON: %w", err)
	}
	_, hasSumSent := summaries.End["sum_sent"]
	_, hasSumReceived := summaries.End["sum_received"]
	if !hasSumSent || !hasSumReceived {
		// Before 3.11, iperf3 only has an ambiguous "sum" for UDP, which
		// does not tell what the receiver got: if nothing arrived, it even
		// reports no loss.
		if _, hasSum := summaries.End["sum"]; hasSum {
			return nil, fmt.Errorf("iperf3 is too old to report the received UDP rate, version 3.11 or newer is needed (brew install iperf3 / dnf install iperf3)")
		}
		return nil, fmt.Errorf("no throughput summary found in iperf3 JSON")
	}

	if result.End.SumSent.BitsPerSecond == 0 {
		return nil, fmt.Errorf("iperf3 reported no data sent")
	}
	if result.End.SumReceived.BitsPerSecond == 0 {
		return nil, fmt.Errorf("iperf3 reported no data received (%s sent)", FormatMbps(result.End.SumSent.BitsPerSecond))
	}
	return &result, nil
}
