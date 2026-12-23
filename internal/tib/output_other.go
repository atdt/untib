//go:build !unix && !windows

package tib

import (
	"errors"
	"os"
)

func isLinkUnsupported(err error) bool {
	return errors.Is(err, errors.ErrUnsupported)
}

// isPathProblem reports whether err concerns one output path, such as a name
// that is too long, rather than the whole destination.
func isPathProblem(err error) bool {
	return errors.Is(err, os.ErrExist)
}
