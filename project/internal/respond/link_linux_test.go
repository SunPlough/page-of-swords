package respond

import (
	"os"
	"path/filepath"
	"testing"
)

// 攻击者可以在网站目录中创建指向外部的链接，不能让它把隔离引向其他文件。
func TestQuarantineDoesNotFollowLinksOutside(t *testing.T) {
	r, site := setup(t)
	outside := t.TempDir()
	secret := write(t, filepath.Join(outside, "a.php"), "x")
	for link, target := range map[string]string{"dir": outside, "file.php": secret} {
		if err := os.Symlink(target, filepath.Join(site, link)); err != nil {
			t.Fatal(err)
		}
	}
	for _, path := range []string{filepath.Join(site, "dir", "a.php"), filepath.Join(site, "dir"), filepath.Join(site, "file.php")} {
		if _, err := propose(t, r, QuarantineFile, path); err == nil {
			t.Errorf("%q 应当被拒绝", path)
		}
	}

	// 申请之后，再把中间目录换成指向外部的链接。
	sub := filepath.Join(site, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	a, err := propose(t, r, QuarantineFile, write(t, filepath.Join(sub, "a.php"), "x"))
	if err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(sub)
	if err := os.Symlink(outside, sub); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Approve(t.Context(), a.ID, "tester"); err == nil {
		t.Error("中间目录被换成链接后不应执行")
	}
	if !exists(secret) {
		t.Error("网站目录以外的文件被移走了")
	}
}
