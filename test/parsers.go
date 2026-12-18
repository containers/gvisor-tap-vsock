package e2e

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

type PingStats struct {
	Min  float64
	Avg  float64
	Max  float64
	Mdev float64
}

var pingRTTRegex = regexp.MustCompile(`rtt min/avg/max/mdev = ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms`)

func ParsePingStats(output string) (*PingStats, error) {
	matches := pingRTTRegex.FindStringSubmatch(output)
	if matches == nil {
		return nil, fmt.Errorf("could not find RTT stats in ping output")
	}
	min, err := strconv.ParseFloat(matches[1], 64)
	if err != nil {
		return nil, fmt.Errorf("failed to parse min RTT: %w", err)
	}
	avg, err := strconv.ParseFloat(matches[2], 64)
	if err != nil {
		return nil, fmt.Errorf("failed to parse avg RTT: %w", err)
	}
	max, err := strconv.ParseFloat(matches[3], 64)
	if err != nil {
		return nil, fmt.Errorf("failed to parse max RTT: %w", err)
	}
	mdev, err := strconv.ParseFloat(matches[4], 64)
	if err != nil {
		return nil, fmt.Errorf("failed to parse mdev RTT: %w", err)
	}
	return &PingStats{Min: min, Avg: avg, Max: max, Mdev: mdev}, nil
}

type DNSQueryTimes struct {
	Times []int
	Avg   float64
}

var (
	digStatusRegex    = regexp.MustCompile(`->>HEADER<<-.*status: (\w+)`)
	digAnswerRegex    = regexp.MustCompile(`;; flags:.* ANSWER: (\d+)`)
	digQueryTimeRegex = regexp.MustCompile(`Query time: (\d+) msec`)
)

// ParseDNSQueryTimes parses the output of `expected` runs of
// `dig +noall +comments +stats`. dig exits successfully and reports a query
// time for error responses too, so a query time is only accepted after a
// NOERROR header with at least one answer.
func ParseDNSQueryTimes(output string, expected int) (*DNSQueryTimes, error) {
	result := &DNSQueryTimes{}
	var total int
	status, answers := "", -1
	for _, line := range strings.Split(output, "\n") {
		if m := digStatusRegex.FindStringSubmatch(line); m != nil {
			status = m[1]
			continue
		}
		if m := digAnswerRegex.FindStringSubmatch(line); m != nil {
			answers, _ = strconv.Atoi(m[1])
			continue
		}
		m := digQueryTimeRegex.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		query := len(result.Times) + 1
		switch {
		case status == "":
			return nil, fmt.Errorf("query %d: no response header in dig output", query)
		case status != "NOERROR":
			return nil, fmt.Errorf("query %d: DNS response status %s", query, status)
		case answers < 1:
			return nil, fmt.Errorf("query %d: DNS response has no answer", query)
		}
		t, err := strconv.Atoi(m[1])
		if err != nil {
			return nil, fmt.Errorf("failed to parse query time: %w", err)
		}
		result.Times = append(result.Times, t)
		total += t
		status, answers = "", -1
	}
	if len(result.Times) != expected {
		return nil, fmt.Errorf("expected %d query times in dig output, found %d", expected, len(result.Times))
	}
	result.Avg = float64(total) / float64(len(result.Times))
	return result, nil
}

func FormatMbps(bitsPerSecond float64) string {
	mbps := bitsPerSecond / 1e6
	return strings.TrimRight(strings.TrimRight(fmt.Sprintf("%.2f", mbps), "0"), ".") + " Mbps"
}
