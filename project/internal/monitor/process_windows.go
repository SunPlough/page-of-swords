package monitor

import (
	"fmt"
	"syscall"
	"time"
	"unsafe"
)

const processQueryLimitedInformation = 0x1000

var queryFullProcessImageName = syscall.NewLazyDLL("kernel32.dll").NewProc("QueryFullProcessImageNameW")

// Processes 列出当前的进程。
func Processes() ([]Process, error) {
	snapshot, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil, fmt.Errorf("读取进程列表失败：%w", err)
	}
	defer syscall.CloseHandle(snapshot)

	var list []Process
	var entry syscall.ProcessEntry32
	entry.Size = uint32(unsafe.Sizeof(entry))
	for err = syscall.Process32First(snapshot, &entry); err == nil; err = syscall.Process32Next(snapshot, &entry) {
		if entry.ProcessID == 0 { // 系统空闲进程
			continue
		}
		p := Process{
			PID:  int(entry.ProcessID),
			PPID: int(entry.ParentProcessID),
			Name: syscall.UTF16ToString(entry.ExeFile[:]),
		}
		readDetails(&p)
		list = append(list, p)
	}
	if err != syscall.ERROR_NO_MORE_FILES {
		return nil, fmt.Errorf("读取进程列表失败：%w", err)
	}
	return list, nil
}

// readDetails 补充路径和时间。系统进程和其他用户的进程可能没有权限读取，此时留空。
func readDetails(p *Process) {
	handle, err := syscall.OpenProcess(processQueryLimitedInformation, false, uint32(p.PID))
	if err != nil {
		return
	}
	defer syscall.CloseHandle(handle)

	var created, exited, kernel, user syscall.Filetime
	if syscall.GetProcessTimes(handle, &created, &exited, &kernel, &user) == nil {
		p.StartedAt = time.Unix(0, created.Nanoseconds()).Truncate(time.Second)
		p.cpuTime = duration(kernel) + duration(user)
	}

	var path [syscall.MAX_LONG_PATH]uint16
	size := uint32(len(path))
	ok, _, _ := queryFullProcessImageName.Call(uintptr(handle), 0,
		uintptr(unsafe.Pointer(&path[0])), uintptr(unsafe.Pointer(&size)))
	if ok != 0 {
		p.Path = syscall.UTF16ToString(path[:size])
	}
}

// duration 转换表示时长的 Filetime，单位是 100 纳秒。
func duration(t syscall.Filetime) time.Duration {
	return time.Duration(int64(t.HighDateTime)<<32|int64(t.LowDateTime)) * 100
}
