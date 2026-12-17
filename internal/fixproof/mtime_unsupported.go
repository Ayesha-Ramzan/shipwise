//go:build !linux && !windows && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd && !solaris

package fixproof

import (
	"errors"
	"os"
	"time"
)

func setFileTime(*os.File, time.Time) error {
	return errors.New("restoring a timestamp through an open file is unsupported on this platform")
}
