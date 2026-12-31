package sitedir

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

func TestOpenStaysInside(t *testing.T) {
	site := t.TempDir()
	root, rel, err := Open([]string{site}, filepath.Join(site, "a", "b.php"))
	if err != nil {
		t.Fatal(err)
	}
	root.Close()
	if rel != filepath.Join("a", "b.php") {
		t.Errorf("got %s", rel)
	}
	for _, path := range []string{site, filepath.Join(site, "..", "x"), t.TempDir(), "b.php", ""} {
		if _, _, err := Open([]string{site}, path); err == nil {
			t.Errorf("%q 应当被拒绝", path)
		}
	}
}
