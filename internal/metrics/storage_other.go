//go:build !linux

package metrics

func statfsUsage(string) (freeB, totalB uint64, ok bool) {
	return 0, 0, false
}
