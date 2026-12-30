package tofucli

import "golang.org/x/sys/unix"

func share(from, to string) error { return unix.Clonefile(from, to, unix.CLONE_NOFOLLOW) }

// unread returns the number of bytes that wait in a pipe.
func unread(fd int) (int, error) {
	const FIONREAD = 0x4004667f
	return unix.IoctlGetInt(fd, FIONREAD)
}
