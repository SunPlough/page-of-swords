package collect

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWatchReportsNestedChanges(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	out := make(chan string, 100)
	done := make(chan error, 1)
	go func() { done <- Watch(ctx, root, func(string) bool { return false }, out) }()
	time.Sleep(200 * time.Millisecond) // 等待监听生效

	expect := func(path string) {
		t.Helper()
		if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		for timeout := time.After(5 * time.Second); ; {
			select {
			case got := <-out:
				if got == path {
					return
				}
			case <-timeout:
				t.Fatalf("没有收到 %s 的变化", path)
			}
		}
	}
	expect(filepath.Join(root, "a", "b", "上传.php"))
	if err := os.MkdirAll(filepath.Join(root, "new", "deep"), 0o755); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	expect(filepath.Join(root, "new", "deep", "x.php"))

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("正常结束不应报错：%v", err)
		}
	case <-time.After(5 * time.Second):
		t.Error("ctx 结束后没有停止")
	}
}
