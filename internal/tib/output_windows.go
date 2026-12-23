//go:build windows

package tib

import (
	"errors"
	"os"
	"syscall"
)

// Win32 error codes returned by CreateHardLink on filesystems without hard
// links (such as FAT32 and exFAT).
const (
	errInvalidFunction syscall.Errno = 1
	errNotSupported    syscall.Errno = 50
)

const (
	errPathNotFound syscall.Errno = 3 // also given if a file is in a folder's place
	errInvalidName  syscall.Errno = 123
	errNameTooLong  syscall.Errno = 206
	errFileTooLarge syscall.Errno = 223
	errDirectory    syscall.Errno = 267
)

func isLinkUnsupported(err error) bool {
	return errors.Is(err, errors.ErrUnsupported) ||
		errors.Is(err, errInvalidFunction) ||
		errors.Is(err, errNotSupported)
}

// isPathProblem reports whether err concerns one output path, such as a name
// that is too long, rather than the whole destination.
func isPathProblem(err error) bool {
	for _, e := range []error{
		os.ErrExist, errPathNotFound, errInvalidName, errNameTooLong, errFileTooLarge, errDirectory,
		syscall.ENOTDIR, syscall.EISDIR, syscall.ENAMETOOLONG,
	} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}
