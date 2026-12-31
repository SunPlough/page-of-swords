package hostfile

import (
	"path/filepath"
	"testing"
)

func TestInUpload(t *testing.T) {
	for path, want := range map[string]bool{
		"/var/www/uploads/2026/a.php": true, "/var/www/Upload/a.php": true,
		"/var/www/uploads.php": false, "/var/www/my-uploads-plugin/a.php": false, "/var/www/a.php": false,
	} {
		if got := InUpload(filepath.FromSlash(path)); got != want {
			t.Errorf("%s: got %v", path, got)
		}
	}
}

func TestOpenUsesSiteAsRoot(t *testing.T) {
	site := t.TempDir()
	root, rel, err := Open([]string{site}, filepath.Join(site, "a", "b.php"))
	if err != nil {
		t.Fatal(err)
	}
	root.Close()
	if rel != filepath.Join("a", "b.php") {
		t.Errorf("got %s", rel)
	}
	if !InSite([]string{site}, filepath.Join(site, "a.php")) || InSite([]string{site}, filepath.Join(site, "..", "a.php")) {
		t.Error("是否位于网站目录判断有误")
	}
}

func TestOpenAnywhere(t *testing.T) {
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	root, rel, err := Open(nil, filepath.Join(dir, "sub", "..", "a.exe"))
	if err != nil {
		t.Fatal(err)
	}
	root.Close()
	if rel != "a.exe" {
		t.Errorf("got %s", rel)
	}
	for _, path := range []string{"", "a.exe", filepath.Join("..", "a.exe"), filepath.VolumeName(dir) + string(filepath.Separator), filepath.Join(dir, "none", "a.exe")} {
		if root, _, err := Open(nil, path); err == nil {
			root.Close()
			t.Errorf("%q 应当被拒绝", path)
		}
	}
}
