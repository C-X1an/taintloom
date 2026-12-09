//go:build linux && amd64

package incremental

import (
	"os"
	"syscall"
)

// Linux x86-64 UAPI __NR_syncfs = 306 (<asm/unistd_64.h>).
const sysSyncfs uintptr = 306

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
