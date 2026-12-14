//go:build windows

package tib

import (
	"errors"
	"syscall"
)

// Win32 error codes returned by CreateHardLink on filesystems without hard
// links (such as FAT32 and exFAT).
const (
	errInvalidFunction syscall.Errno = 1
	errNotSupported    syscall.Errno = 50
)

func isLinkUnsupported(err error) bool {
	return errors.Is(err, errors.ErrUnsupported) ||
		errors.Is(err, errInvalidFunction) ||
		errors.Is(err, errNotSupported)
}
