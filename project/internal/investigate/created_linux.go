package investigate

import (
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// createdAt 返回文件的创建时间，文件系统不支持时返回零值。
func createdAt(f *os.File) time.Time {
	var s unix.Statx_t
	err := unix.Statx(int(f.Fd()), "", unix.AT_EMPTY_PATH, unix.STATX_BTIME, &s)
	if err != nil || s.Mask&unix.STATX_BTIME == 0 {
		return time.Time{}
	}
	return time.Unix(s.Btime.Sec, 0)
}
