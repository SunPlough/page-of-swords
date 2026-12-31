package monitor

import (
	"fmt"
	"os"
	"strings"
)

// CommandLine 返回正在运行的进程的命令行，没有权限或进程已退出时为空。
func CommandLine(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(strings.ReplaceAll(string(data), "\x00", " "))
}
