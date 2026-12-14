//go:build !unix && !windows

package tib

import "errors"

func isLinkUnsupported(err error) bool {
	return errors.Is(err, errors.ErrUnsupported)
}
