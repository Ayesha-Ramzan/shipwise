//go:build darwin || dragonfly || freebsd || netbsd || openbsd || solaris

package fixproof

import (
	"os"
	"time"

	"golang.org/x/sys/unix"
)

func setFileTime(f *os.File, t time.Time) error {
	stamp := unix.NsecToTimeval(t.UnixNano())
	return unix.Futimes(int(f.Fd()), []unix.Timeval{stamp, stamp})
}
