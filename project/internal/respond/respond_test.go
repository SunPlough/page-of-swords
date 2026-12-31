package respond

import (
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/monitor"
)

// TestMain 让测试程序可以充当一个什么都不做的子进程，供结束进程的测试使用。
func TestMain(m *testing.M) {
	if os.Getenv("RESPOND_TEST_CHILD") == "1" {
		time.Sleep(time.Minute)
		return
	}
	os.Exit(m.Run())
}

func setup(t *testing.T) (r *Responder, site string) {
	t.Helper()
	site, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r, err = New(Options{SiteDirs: []string{site}, DataDir: t.TempDir(), TrustedIPs: []netip.Prefix{netip.MustParsePrefix("8.8.4.0/24")}})
	if err != nil {
		t.Fatal(err)
	}
	r.firewall = &fakeFirewall{} // 测试不能修改真实的防火墙
	return r, site
}

func propose(t *testing.T, r *Responder, kind, target string) (Action, error) {
	t.Helper()
	a, err := r.Prepare(t.Context(), Request{Kind: kind, Target: target, Reason: "可疑"})
	if err != nil {
		return a, err
	}
	return r.Submit(a)
}

func write(t *testing.T, path, content string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

func TestQuarantineAndUndo(t *testing.T) {
	r, site := setup(t)
	path := write(t, filepath.Join(site, "a.php"), "shell")
	a, err := propose(t, r, QuarantineFile, path)
	if err != nil {
		t.Fatal(err)
	}
	if !exists(path) {
		t.Fatal("只提交申请时不应移动文件")
	}
	if _, err := propose(t, r, QuarantineFile, path); err == nil {
		t.Error("同样的申请不应重复")
	}

	a, err = r.Approve(t.Context(), a.ID, "tester")
	if err != nil {
		t.Fatal(err)
	}
	if a.Status != StatusDone || a.DecidedBy != "tester" || exists(path) || !exists(r.quarantinePath(a.ID)) {
		t.Errorf("隔离后状态有误：%+v", a)
	}
	if _, err := r.Approve(t.Context(), a.ID, "tester"); err == nil {
		t.Error("不应重复执行")
	}

	write(t, path, "新文件")
	if _, err := r.Undo(t.Context(), a.ID, "tester"); err == nil {
		t.Error("原处已有同名文件时不应覆盖")
	}
	os.Remove(path)
	if _, err := r.Undo(t.Context(), a.ID, "tester"); err != nil {
		t.Fatal(err)
	}
	if data, _ := os.ReadFile(path); string(data) != "shell" {
		t.Errorf("恢复的内容有误：%q", data)
	}
	if saved, _ := r.Action(a.ID); saved.Status != StatusUndone {
		t.Errorf("保存的状态为 %s", saved.Status)
	}
	if _, err := propose(t, r, QuarantineFile, path); err == nil {
		t.Error("维护者撤销过的处置不应再次申请")
	}
}

func TestQuarantineRefusesChangedFile(t *testing.T) {
	r, site := setup(t)
	path := write(t, filepath.Join(site, "a.php"), "old")
	a, err := propose(t, r, QuarantineFile, path)
	if err != nil {
		t.Fatal(err)
	}
	write(t, path, "new")
	if a, err = r.Approve(t.Context(), a.ID, "tester"); err == nil || a.Status != StatusFailed {
		t.Errorf("文件变化后不应执行：%+v，%v", a, err)
	}
	if !exists(path) || exists(r.quarantinePath(a.ID)) {
		t.Error("失败后应保留原文件，并清理副本")
	}
}

func TestQuarantineOutsideSite(t *testing.T) {
	r, _ := setup(t)
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	path := write(t, filepath.Join(dir, "a.bin"), "MZ")
	a, err := propose(t, r, QuarantineFile, path)
	if err != nil {
		t.Fatal(err)
	}
	if a, err = r.Approve(t.Context(), a.ID, "tester"); err != nil || exists(path) {
		t.Fatalf("没有移走：%+v，%v", a, err)
	}
	if _, err := r.Undo(t.Context(), a.ID, "tester"); err != nil || !exists(path) {
		t.Errorf("没有恢复：%v", err)
	}
}

// 这里只提交申请，不会执行，因此可以使用真实的系统文件。
func TestQuarantineProtectsSystem(t *testing.T) {
	r, site := setup(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	own := filepath.Dir(r.quarantineDir)
	for _, path := range append(systemFiles(), exe, write(t, filepath.Join(own, "a.json"), "x"), site, "a.php", "") {
		if a, err := propose(t, r, QuarantineFile, path); err == nil {
			t.Errorf("%q 应当被拒绝：%+v", path, a.File)
		} else {
			t.Log(path, err)
		}
	}
}

func TestQuarantineRefusesRunningProgram(t *testing.T) {
	r, _ := setup(t)
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	program, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	path := filepath.Join(dir, "child.exe")
	if err := os.WriteFile(path, program, 0o755); err != nil {
		t.Fatal(err)
	}
	child := startChild(t, path)
	a, err := propose(t, r, QuarantineFile, path)
	if err != nil || len(a.File.Running) != 1 || a.File.Running[0] != child.Process.Pid {
		t.Fatalf("应列出正在运行的进程 %d：%+v，%v", child.Process.Pid, a.File, err)
	}
	if _, err := r.Approve(t.Context(), a.ID, "tester"); err == nil || !strings.Contains(err.Error(), "正在运行") || !exists(path) {
		t.Errorf("运行期间不应隔离：%v", err)
	}
	child.Process.Kill()
	child.Wait()
	if a, err = propose(t, r, QuarantineFile, path); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Approve(t.Context(), a.ID, "tester"); err != nil || exists(path) {
		t.Errorf("进程结束后应能隔离：%v", err)
	}
}

func TestRejectedActionIsNotProposedAgain(t *testing.T) {
	r, site := setup(t)
	path := write(t, filepath.Join(site, "a.php"), "v1")
	a, err := propose(t, r, QuarantineFile, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reject(a.ID, "tester"); err != nil {
		t.Fatal(err)
	}
	if _, err := propose(t, r, QuarantineFile, path); err == nil || !strings.Contains(err.Error(), "拒绝") {
		t.Errorf("got %v", err)
	}
	write(t, path, "v2")
	if b, err := propose(t, r, QuarantineFile, path); err != nil || b.ID != a.ID+1 {
		t.Errorf("内容变化后应允许重新申请：%+v，%v", b, err)
	}
}

func TestNewRejectsDataDirInsideSite(t *testing.T) {
	site := t.TempDir()
	if _, err := New(Options{SiteDirs: []string{site}, DataDir: filepath.Join(site, "data")}); err == nil {
		t.Error("应当拒绝")
	}
}

func startChild(t *testing.T, exe string) *exec.Cmd {
	t.Helper()
	child := exec.Command(exe)
	child.Env = append(os.Environ(), "RESPOND_TEST_CHILD=1")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { child.Process.Kill(); child.Wait() })
	return child
}

func TestKillChild(t *testing.T) {
	r, _ := setup(t)
	child := startChild(t, os.Args[0])
	exited := make(chan struct{})
	go func() { child.Process.Wait(); close(exited) }()

	a, err := propose(t, r, KillProcess, strconv.Itoa(child.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-exited:
		t.Fatal("只提交申请时不应结束进程")
	case <-time.After(100 * time.Millisecond):
	}
	if a, err = r.Approve(t.Context(), a.ID, "tester"); err != nil || a.Status != StatusDone {
		t.Fatalf("%+v，%v", a, err)
	}
	select {
	case <-exited:
	case <-time.After(5 * time.Second):
		t.Error("进程没有退出")
	}
}

func TestKillRefusesReusedPID(t *testing.T) {
	child := startChild(t, os.Args[0])
	p, err := monitor.FindProcess(child.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	p.StartedAt = p.StartedAt.Add(-time.Hour)
	if _, err := kill(t.Context(), &Action{Process: &ProcessTarget{Process: p}}); err == nil {
		t.Error("身份不符时不应执行")
	}
	if _, err := monitor.FindProcess(child.Process.Pid); err != nil {
		t.Errorf("子进程不应受影响：%v", err)
	}
}

func TestProposeKillProtectsSystem(t *testing.T) {
	r, _ := setup(t)
	for _, pid := range []int{os.Getpid(), os.Getppid(), 1, 4, -1} {
		if _, err := propose(t, r, KillProcess, strconv.Itoa(pid)); err == nil {
			t.Errorf("进程 %d 应当受保护", pid)
		}
	}
	for path, want := range map[string]bool{
		"/usr/sbin/nginx": true, "/usr/sbin/php-fpm8.3": true, "/usr/sbin/sshd (deleted)": true,
		"/tmp/xmrig": false, "/usr/bin/bash": false,
	} {
		// 进程名可以随意冒充，只看程序文件名。
		if got := isProtected(monitor.Process{PID: 999, Name: "nginx", Path: path}); got != want {
			t.Errorf("%s: got %v, want %v", path, got, want)
		}
	}
}
