//go:build !(linux && (amd64 || arm64))

package incremental

import "syscall"

func syncFilesystem(dir string) error {
	_ = dir
	return syscall.ENOSYS
}
