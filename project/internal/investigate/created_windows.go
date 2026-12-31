package investigate

import (
	"io/fs"
	"os"
	"syscall"
	"time"
)

// createdAt 返回文件的创建时间，读不到时返回零值。
func createdAt(_ *os.File, info fs.FileInfo) time.Time {
	data, ok := info.Sys().(*syscall.Win32FileAttributeData)
	if !ok {
		return time.Time{}
	}
	return time.Unix(0, data.CreationTime.Nanoseconds()).Truncate(time.Second)
}
