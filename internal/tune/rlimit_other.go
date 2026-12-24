//go:build !unix

package tune

import "errors"

func defaultUlimitNoFile() (uint64, error) {
	return 0, errors.New("ulimit -n unavailable on this platform")
}
