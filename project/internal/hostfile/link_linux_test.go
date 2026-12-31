package hostfile

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenRefusesLink(t *testing.T) {
	dir, target := t.TempDir(), t.TempDir()
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	_, _, err := Open(nil, filepath.Join(link, "a"))
	if err == nil || !strings.Contains(err.Error(), filepath.Join(target, "a")) {
		t.Errorf("应当拒绝，并说明实际位置：%v", err)
	}
	for _, path := range []string{"/proc/kmsg", "/tmp/../sys/kernel/a"} {
		if err := Check(path); err == nil {
			t.Errorf("%s 应当被拒绝", path)
		}
	}
}
