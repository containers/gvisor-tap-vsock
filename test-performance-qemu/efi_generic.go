//go:build !(darwin && arm64)

package e2e_performance_qemu

func efiArgs(_ string) ([]string, error) {
	return nil, nil
}
