package collect

import (
	"context"
	"os/exec"
	"strconv"
	"testing"
	"time"
)

// 安全日志需要管理员权限，这里用普通用户也能读取的 PowerShell 日志验证订阅和续读。
func TestReadFollowsAndResumes(t *testing.T) {
	s := source{"Microsoft-Windows-PowerShell/Operational", "*[System[EventID=40961]]"}
	trigger := func() {
		if err := exec.Command("powershell", "-NoProfile", "-Command", "exit").Run(); err != nil {
			t.Skip("无法运行 PowerShell：", err)
		}
	}
	// next 从 cursor 之后开始读，返回第一条记录的位置。
	next := func(cursor string, during func()) uint64 {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute) // 电脑繁忙时，启动 PowerShell 就要好几秒
		defer cancel()
		out := make(chan Record, 10)
		done := make(chan error, 1)
		go func() { done <- s.read(ctx, cursor, out) }()
		time.Sleep(200 * time.Millisecond)
		during()
		start := time.Now()
		select {
		case r := <-out:
			if waited := time.Since(start); waited > 5*time.Second {
				t.Errorf("等了 %v 才收到，说明没有得到通知", waited)
			}
			during() // 读完一批之后，仍要能收到新的记录
			select {
			case <-out:
			case err := <-done:
				t.Fatalf("没有继续读取：%v", err)
			}
			cancel()
			if err := <-done; err != nil {
				t.Errorf("正常结束不应报错：%v", err)
			}
			id, err := strconv.ParseUint(r.Cursor, 10, 64)
			if err != nil || r.Problem != "" {
				t.Fatalf("记录有误：%+v", r)
			}
			return id
		case err := <-done:
			t.Fatalf("没有收到记录：%v", err)
			return 0
		}
	}
	first := next("", trigger)
	trigger() // 没有程序在读取时产生的记录
	if second := next(strconv.FormatUint(first, 10), trigger); second <= first {
		t.Errorf("应从 %d 之后续读，实际读到 %d", first, second)
	}
}

func TestReadReportsMissingPermission(t *testing.T) {
	if Ready() == nil {
		t.Skip("当前有管理员权限，并且已经打开记录")
	}
	if err := (source{"不存在的日志", "*"}).read(t.Context(), "", nil); err == nil {
		t.Error("打不开日志时应报错")
	}
}
