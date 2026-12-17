package fixproof

import (
	"os"
	"time"

	"golang.org/x/sys/windows"
)

func setFileTime(f *os.File, t time.Time) error {
	stamp := windows.NsecToFiletime(t.UnixNano())
	return windows.SetFileTime(windows.Handle(f.Fd()), nil, &stamp, &stamp)
}
