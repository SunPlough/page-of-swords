package monitor

import (
	"context"
	"errors"
	"math"
	"strings"
	"time"
)

// Process 是某一时刻的进程信息。
type Process struct {
	PID  int    `json:"pid"`
	PPID int    `json:"ppid"`
	Name string `json:"name"`
	// Path 是程序路径，权限不足时为空。
	Path string `json:"path,omitempty"`
	// User 是运行进程的用户，目前只在 Linux 上提供。
	User string `json:"user,omitempty"`
	// StartedAt 精确到秒，权限不足时为零值。
	StartedAt time.Time `json:"started_at,omitzero"`
	// CPUPercent 以单个核心为 100%，只由 ProcessesWithCPU 填写。
	CPUPercent float64 `json:"cpu_percent,omitempty"`

	cpuTime time.Duration
}

// Same 判断两次读到的是不是同一个进程，用来防止 PID 被重复使用。
func (p Process) Same(other Process) bool {
	// Linux 的启动时间由开机时间推算，校时后可能有一两秒的偏差。
	// 程序运行时删掉自身文件后，Linux 会在路径后加上 (deleted)。
	path := func(s string) string { return strings.TrimSuffix(s, " (deleted)") }
	return p.PID == other.PID && path(p.Path) == path(other.Path) &&
		p.StartedAt.Sub(other.StartedAt).Abs() <= 2*time.Second
}

const cpuSampleTime = time.Second

// ProcessesWithCPU 间隔一秒读取两次进程，算出这段时间的 CPU 占用。
func ProcessesWithCPU(ctx context.Context) ([]Process, error) {
	before, err := Processes()
	if err != nil {
		return nil, err
	}
	start := time.Now()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-time.After(cpuSampleTime):
	}
	after, err := Processes()
	if err != nil {
		return nil, err
	}
	elapsed := time.Since(start)

	earlier := make(map[int]Process, len(before))
	for _, p := range before {
		earlier[p.PID] = p
	}
	for i, p := range after {
		if old, ok := earlier[p.PID]; ok && old.Same(p) {
			percent := float64(p.cpuTime-old.cpuTime) / float64(elapsed) * 100
			after[i].CPUPercent = math.Round(percent*10) / 10
		}
	}
	return after, nil
}

// ErrProcessNotFound 表示进程不存在，可能已经退出。
var ErrProcessNotFound = errors.New("找不到该进程，可能已经退出")

// FindProcess 查找指定的进程，不存在时返回 ErrProcessNotFound。
func FindProcess(pid int) (Process, error) {
	list, err := Processes()
	if err != nil {
		return Process{}, err
	}
	for _, p := range list {
		if p.PID == pid {
			return p, nil
		}
	}
	return Process{}, ErrProcessNotFound
}
