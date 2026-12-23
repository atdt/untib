//go:build unix

package tib

import (
	"errors"
	"os"
	"syscall"
)

func isLinkUnsupported(err error) bool {
	return errors.Is(err, errors.ErrUnsupported) ||
		errors.Is(err, syscall.EPERM) ||
		errors.Is(err, syscall.ENOTSUP) ||
		errors.Is(err, syscall.EOPNOTSUPP) ||
		errors.Is(err, syscall.ENOSYS)
}

// isPathProblem reports whether err concerns one output path, such as a name
// that is too long, rather than the whole destination.
func isPathProblem(err error) bool {
	for _, e := range []error{
		os.ErrExist, syscall.ENOTDIR, syscall.EISDIR, syscall.ENAMETOOLONG,
		syscall.EINVAL, syscall.EILSEQ, // characters that the filesystem refuses
		syscall.EFBIG,
	} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}
