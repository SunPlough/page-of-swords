package respond

import (
	"path/filepath"

	"golang.org/x/sys/windows"
)

// systemDirs 返回系统目录和引导文件，以及其中的临时目录。
func systemDirs() (system, except []string) {
	dir, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		dir = `C:\Windows`
	}
	drive := filepath.VolumeName(dir) + `\`
	return []string{dir, drive + "Boot", drive + "EFI", drive + "Recovery", drive + "bootmgr"}, []string{filepath.Join(dir, "Temp")}
}
