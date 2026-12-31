package monitor

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestProcessesFindsSelf(t *testing.T) {
	list, err := ProcessesWithCPU(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(list, func(p Process) bool { return p.PID == os.Getpid() })
	if i < 0 {
		t.Fatal("没有找到测试进程自己")
	}
	self := list[i]
	exe, _ := os.Executable()
	if filepath.Base(self.Path) != filepath.Base(exe) || self.PPID != os.Getppid() {
		t.Errorf("进程信息有误：%+v，程序 %s，父进程 %d", self, exe, os.Getppid())
	}
	if age := time.Since(self.StartedAt); age < 0 || age > 5*time.Minute {
		t.Errorf("启动时间有误：%v", self.StartedAt)
	}
	again, err := FindProcess(self.PID)
	if err != nil || !again.Same(self) {
		t.Errorf("两次读到的应是同一个进程：%+v，%v", again, err)
	}
}

func TestProcessesWithCPUMeasuresBusyLoop(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	go func() {
		for ctx.Err() == nil {
		}
	}()
	list, err := ProcessesWithCPU(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range list {
		if p.PID == os.Getpid() && (p.CPUPercent < 30 || p.CPUPercent > 400) {
			t.Errorf("一个协程满载时 CPU 占用为 %v%%", p.CPUPercent)
		}
	}
}

func TestSameRejectsReusedPID(t *testing.T) {
	now := time.Now()
	p := Process{PID: 10, Path: "/tmp/x", StartedAt: now}
	if !p.Same(Process{PID: 10, Path: "/tmp/x (deleted)", StartedAt: now.Add(time.Second)}) {
		t.Error("应视为同一个进程")
	}
	if p.Same(Process{PID: 10, Path: "/tmp/x", StartedAt: now.Add(time.Minute)}) || p.Same(Process{PID: 10, Path: "/bin/y", StartedAt: now}) {
		t.Error("应视为不同的进程")
	}
}

func TestConnectionsFindsOwnSockets(t *testing.T) {
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0"} {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Logf("跳过 %s：%v", addr, err)
			continue
		}
		defer ln.Close()
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()

		list, err := Connections()
		if err != nil {
			t.Fatal(err)
		}
		server := netip.MustParseAddrPort(ln.Addr().String())
		client := netip.MustParseAddrPort(conn.LocalAddr().String())
		for _, want := range []Connection{
			{State: StateListen, Local: server, PID: os.Getpid()},
			{State: StateEstablished, Local: client, Remote: server, PID: os.Getpid()},
		} {
			if !slices.Contains(list, want) {
				t.Errorf("没有找到 %+v", want)
			}
		}
	}
}

func TestRecentScripts(t *testing.T) {
	dir := t.TempDir()
	old := time.Now().Add(-48 * time.Hour)
	for name, modified := range map[string]time.Time{
		"index.php":               old,
		"uploads/a.php":           time.Now(),
		"uploads/b.PHP.jpg":       time.Now().Add(-time.Hour),
		"uploads/photo.jpg":       time.Now(),
		"uploads/.htaccess":       time.Now().Add(-2 * time.Hour),
		"node_modules/x/build.sh": time.Now(),
	} {
		path := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(path), 0o755)
		if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		os.Chtimes(path, modified, modified)
	}
	files, unreadable, err := RecentScripts(t.Context(), []string{dir}, time.Now().Add(-24*time.Hour))
	if err != nil || unreadable != 0 {
		t.Fatal(err, unreadable)
	}
	var got []string
	for _, f := range files {
		got = append(got, filepath.Base(f.Path))
	}
	if want := []string{"a.php", "b.PHP.jpg", ".htaccess"}; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if _, _, err := RecentScripts(t.Context(), []string{filepath.Join(dir, "none")}, old); err == nil {
		t.Error("目录不存在时应当报错")
	}
}
