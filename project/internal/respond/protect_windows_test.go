package respond

import (
	"os"
	"path/filepath"
)

func systemFiles() []string {
	root := os.Getenv("SystemRoot")
	return []string{
		filepath.Join(root, "explorer.exe"),
		filepath.Join(root, "System32", "notepad.exe"), // 签名登记在系统目录文件中
		filepath.Join(root, "System32", "drivers", "etc", "hosts"),
		filepath.Join(root, "win.ini"),
	}
}
