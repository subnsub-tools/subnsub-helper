//go:build !linux

package transport

import "errors"

func renameNew(from, to string) error { return errors.ErrUnsupported }
