package monitor

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// CommandLine 返回正在运行的进程的命令行，没有权限或进程已退出时为空。
func CommandLine(pid int) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	// 命令行最长 32767 个字符，前面还有一个指向它的结构。
	buf := make([]uint64, 9<<10)
	err = windows.NtQueryInformationProcess(h, windows.ProcessCommandLineInformation, unsafe.Pointer(&buf[0]), uint32(len(buf)*8), nil)
	if err != nil {
		return ""
	}
	return (*windows.NTUnicodeString)(unsafe.Pointer(&buf[0])).String()
}
