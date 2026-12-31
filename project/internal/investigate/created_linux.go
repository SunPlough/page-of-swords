package investigate

import (
	"io/fs"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// createdAt 返回 dir 中一个文件的创建时间，文件系统不支持时返回零值。
func createdAt(dir *os.File, info fs.FileInfo) time.Time {
	var s unix.Statx_t
	err := unix.Statx(int(dir.Fd()), info.Name(), unix.AT_SYMLINK_NOFOLLOW, unix.STATX_BTIME, &s)
	if err != nil || s.Mask&unix.STATX_BTIME == 0 {
		return time.Time{}
	}
	return time.Unix(s.Btime.Sec, 0)
}
