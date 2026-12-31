package hostfile

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// Check 检查 path 是不是本机磁盘上的完整路径。
// 不接受网络路径，因为访问它会向对方服务器发送本机的登录凭据。
func Check(path string) error {
	volume := filepath.VolumeName(path)
	if !filepath.IsAbs(path) || len(volume) != 2 || strings.Contains(path[2:], ":") {
		return errors.New(`需要填写本机文件的完整路径，例如 C:\dir\a.exe`)
	}
	return nil
}

func realPath(f *os.File) (string, error) {
	buf := make([]uint16, 32<<10)
	n, err := windows.GetFinalPathNameByHandle(windows.Handle(f.Fd()), &buf[0], uint32(len(buf)), 0)
	if err != nil {
		return "", err
	}
	return strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`), nil
}

func samePath(a, b string) bool { return strings.EqualFold(a, b) }
