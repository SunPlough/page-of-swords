package hostfile

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// 目录联接不需要管理员权限就能创建，攻击者可以用它把隔离引向别处。
func TestOpenRefusesJunction(t *testing.T) {
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	target, _ := filepath.EvalSymlinks(t.TempDir())
	link := filepath.Join(dir, "link")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Fatalf("%v：%s", err, out)
	}
	_, _, err := Open(nil, filepath.Join(link, "a.exe"))
	if err == nil || !strings.Contains(err.Error(), filepath.Join(target, "a.exe")) {
		t.Errorf("应当拒绝，并说明实际位置：%v", err)
	}
}

func TestCheckRefusesNetworkPath(t *testing.T) {
	for _, path := range []string{`\\203.0.113.9\share\a.exe`, `//203.0.113.9/share/a.exe`, `\\?\C:\a.exe`, `\\.\PhysicalDrive0`, `C:a.exe`, `C:\a.txt:hidden`} {
		if err := Check(path); err == nil {
			t.Errorf("%s 应当被拒绝", path)
		}
	}
}
