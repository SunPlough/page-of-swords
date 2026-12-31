package oscmd

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestRunIgnoresOtherDirectories(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "fake.exe"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Chdir(dir)
	for _, name := range []string{"fake.exe", filepath.Join(dir, "fake.exe")} {
		if _, err := Run(t.Context(), "", name); !errors.Is(err, ErrNotInstalled) {
			t.Errorf("%s 不在系统目录中，不应运行：%v", name, err)
		}
	}
}
