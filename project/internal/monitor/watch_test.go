package monitor

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/store"
)

// 用真实的系统数据运行一遍完整的监控。
func TestWatch(t *testing.T) {
	s, err := store.Open(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	dir := t.TempDir()
	write(t, filepath.Join(dir, "index.php"), "原有内容")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	lines, done := make(chan string, 100), make(chan error, 1)
	go func() {
		o := Options{Store: s, SiteDirs: []string{filepath.ToSlash(dir) + "/"}, LearningDays: 7, Print: func(l string) { lines <- l }}
		done <- Watch(ctx, o)
	}()
	wait := func(want string) {
		t.Helper()
		for {
			select {
			case got := <-lines:
				t.Log(got)
				if strings.Contains(got, want) {
					return
				}
			case <-ctx.Done():
				t.Fatalf("没有等到：%s", want)
			}
		}
	}
	wait("监控已启动")
	write(t, filepath.Join(dir, "shell.php"), "x")
	wait("shell.php")
	cancel()
	if err := <-done; err != nil {
		t.Errorf("正常停止时不应返回错误：%v", err)
	}
}
