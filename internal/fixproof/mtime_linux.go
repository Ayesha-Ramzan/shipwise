package fixproof

import (
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

func setFileTime(f *os.File, t time.Time) error {
	ns := unix.NsecToTimespec(t.UnixNano())
	if err := unix.UtimesNanoAt(int(f.Fd()), "", []unix.Timespec{ns, ns}, unix.AT_EMPTY_PATH); err == nil {
		return nil
	}
	// Older Linux kernels can update the same open file through procfs.
	return os.Chtimes(fmt.Sprintf("/proc/self/fd/%d", f.Fd()), t, t)
}
