//go:build !darwin

package ipc

import "time"

func watch(string) (wait, stop func()) {
	return func() { time.Sleep(200 * time.Millisecond) }, func() {}
}
