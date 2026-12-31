package monitor

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// clockTick 是 /proc 中一个时间单位的长度。各主流架构对用户空间都固定为每秒 100 个。
const clockTick = 10 * time.Millisecond

// Processes 列出当前的进程，不含内核线程。
func Processes() ([]Process, error) {
	boot, err := bootTime()
	if err != nil {
		return nil, fmt.Errorf("读取开机时间失败：%w", err)
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, fmt.Errorf("读取进程列表失败：%w", err)
	}
	var list []Process
	users := map[uint32]string{}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		p, err := readProcess(pid, boot, users)
		if err != nil || p.PID == 2 || p.PPID == 2 { // 刚好退出的进程，或内核线程
			continue
		}
		list = append(list, p)
	}
	return list, nil
}

func readProcess(pid int, boot time.Time, users map[uint32]string) (Process, error) {
	dir := filepath.Join("/proc", strconv.Itoa(pid))
	stat, err := os.ReadFile(filepath.Join(dir, "stat"))
	if err != nil {
		return Process{}, err
	}
	p, err := parseStat(string(stat), boot)
	if err != nil {
		return Process{}, err
	}
	p.PID = pid
	p.Path, _ = os.Readlink(filepath.Join(dir, "exe")) // 权限不足时留空
	if info, err := os.Stat(dir); err == nil {
		p.User = userName(info.Sys().(*syscall.Stat_t).Uid, users)
	}
	return p, nil
}

// parseStat 解析 /proc/<pid>/stat。进程名可以包含空格、括号和换行，所以从最后一个右括号开始切分。
func parseStat(stat string, boot time.Time) (Process, error) {
	open, end := strings.Index(stat, "("), strings.LastIndex(stat, ")")
	if open < 0 || end < open {
		return Process{}, errors.New("进程信息格式有误")
	}
	fields := strings.Fields(stat[end+1:])
	if len(fields) < 20 {
		return Process{}, errors.New("进程信息格式有误")
	}
	var numbers [4]int64
	for i, index := range []int{1, 11, 12, 19} { // 父进程、用户态时间、内核态时间、启动时间
		n, err := strconv.ParseInt(fields[index], 10, 64)
		if err != nil {
			return Process{}, err
		}
		numbers[i] = n
	}
	return Process{
		Name:      stat[open+1 : end],
		PPID:      int(numbers[0]),
		cpuTime:   time.Duration(numbers[1]+numbers[2]) * clockTick,
		StartedAt: boot.Add(time.Duration(numbers[3]) * clockTick).Truncate(time.Second),
	}, nil
}

func bootTime() (time.Time, error) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return time.Time{}, err
	}
	for line := range strings.Lines(string(data)) {
		if value, ok := strings.CutPrefix(line, "btime "); ok {
			seconds, err := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
			return time.Unix(seconds, 0), err
		}
	}
	return time.Time{}, errors.New("/proc/stat 中没有 btime")
}

func userName(uid uint32, cache map[uint32]string) string {
	if name, ok := cache[uid]; ok {
		return name
	}
	name := strconv.FormatUint(uint64(uid), 10)
	if u, err := user.LookupId(name); err == nil {
		name = u.Username
	}
	cache[uid] = name
	return name
}
