//go:build !darwin

package tofucli

import "errors"

func share(from, to string) error { return errors.ErrUnsupported }

func unread(fd int) (int, error) { return 0, errors.ErrUnsupported }
