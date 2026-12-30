package ipc

import (
	"time"

	"golang.org/x/sys/unix"
)

// watch returns a function that waits for a change in dir, for a second at
// most.
func watch(dir string) (wait, stop func()) {
	pause := func() { time.Sleep(200 * time.Millisecond) }
	queue, err := unix.Kqueue()
	if err != nil {
		return pause, func() {}
	}
	fd, err := unix.Open(dir, unix.O_EVTONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		unix.Close(queue)
		return pause, func() {}
	}
	stop = func() { unix.Close(fd); unix.Close(queue) }
	var change unix.Kevent_t
	unix.SetKevent(&change, fd, unix.EVFILT_VNODE, unix.EV_ADD|unix.EV_CLEAR)
	change.Fflags = unix.NOTE_WRITE | unix.NOTE_DELETE | unix.NOTE_RENAME
	if _, err := unix.Kevent(queue, []unix.Kevent_t{change}, nil, nil); err != nil {
		return pause, stop
	}
	return func() {
		second := unix.Timespec{Sec: 1}
		if _, err := unix.Kevent(queue, nil, make([]unix.Kevent_t, 1), &second); err != nil && err != unix.EINTR {
			pause()
		}
	}, stop
}
