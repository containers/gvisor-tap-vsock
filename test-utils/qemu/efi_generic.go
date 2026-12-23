//go:build !(darwin && arm64)

package qemu

func efiArgs(_ string) ([]string, error) {
	return nil, nil
}
