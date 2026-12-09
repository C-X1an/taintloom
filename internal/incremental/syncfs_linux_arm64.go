//go:build linux && arm64

package incremental

import (
	"os"
	"syscall"
)

// Linux arm64 UAPI __NR_syncfs = 267 (<asm-generic/unistd.h>).
const sysSyncfs uintptr = 267

func syncFilesystem(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	_, _, errno := syscall.Syscall(sysSyncfs, d.Fd(), 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
