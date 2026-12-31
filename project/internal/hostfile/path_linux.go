package hostfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Check 检查 path 是不是本机磁盘上的完整路径。
// /proc 和 /sys 中的文件由内核临时生成，读取它们可能卡住，也没有检查的意义。
func Check(path string) error {
	if !filepath.IsAbs(path) {
		return errors.New("需要填写本机文件的完整路径，例如 /tmp/a")
	}
	for _, dir := range []string{"/proc", "/sys"} {
		if path = filepath.Clean(path); path == dir || strings.HasPrefix(path, dir+"/") {
			return fmt.Errorf("%s 中不是磁盘上的文件，无法检查", dir)
		}
	}
	return nil
}

func realPath(f *os.File) (string, error) {
	return os.Readlink(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
}

func samePath(a, b string) bool { return a == b }
