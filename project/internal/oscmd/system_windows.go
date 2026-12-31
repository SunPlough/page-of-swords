package oscmd

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

func systemDirs() []string {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return nil
	}
	return []string{system, filepath.Join(system, "WindowsPowerShell", "v1.0")}
}

func environment() []string { return os.Environ() }
