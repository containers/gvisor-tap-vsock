package e2e

import (
	"testing"

	ginkgotypes "github.com/onsi/ginkgo/v2/types"
	"github.com/stretchr/testify/require"
)

func TestSpecTotals_CountsSpecsWithoutReportEntries(t *testing.T) {
	report := ginkgotypes.Report{SpecReports: ginkgotypes.SpecReports{
		{LeafNodeType: ginkgotypes.NodeTypeIt, State: ginkgotypes.SpecStatePassed,
			ReportEntries: ginkgotypes.ReportEntries{{Name: "tcp_sent"}}},
		{LeafNodeType: ginkgotypes.NodeTypeIt, State: ginkgotypes.SpecStatePassed},
		{LeafNodeType: ginkgotypes.NodeTypeIt, State: ginkgotypes.SpecStateSkipped},
		{LeafNodeType: ginkgotypes.NodeTypeIt, State: ginkgotypes.SpecStateFailed},
		// Suite setup nodes are not specs.
		{LeafNodeType: ginkgotypes.NodeTypeBeforeSuite, State: ginkgotypes.SpecStatePassed},
	}}

	passed, failed, skipped := specTotals(report)
	require.Equal(t, 2, passed)
	require.Equal(t, 1, failed)
	require.Equal(t, 1, skipped)
}
