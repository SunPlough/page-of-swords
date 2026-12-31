package investigate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFileOrigin(t *testing.T) {
	root := os.Getenv("SystemRoot")
	explorer := filepath.Join(root, "explorer.exe")
	content, err := os.ReadFile(explorer)
	if err != nil {
		t.Fatal(err)
	}
	dir, _ := filepath.EvalSymlinks(t.TempDir())
	write := func(name string, content []byte) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, content, 0o644); err != nil {
			t.Fatal(err)
		}
		return path
	}
	changed := bytes.Clone(content)
	changed[len(changed)/2] ^= 1
	for path, want := range map[string]Origin{
		explorer: {OriginTrusted, "Microsoft Windows"},
		filepath.Join(root, "System32", "notepad.exe"): {OriginTrusted, "Microsoft Windows"},
		write("copy.exe", content):                     {OriginTrusted, "Microsoft Windows"},
		write("changed.exe", changed):                  {OriginNone, "被改过"},
		write("plain.exe", []byte("MZ")):               {OriginNone, "没有数字签名"},
		write("empty.txt", nil):                        {OriginNone, "没有数字签名"},
	} {
		f, err := InspectFile(t.Context(), nil, path)
		if err != nil {
			t.Error(err)
			continue
		}
		if f.Origin.Status != want.Status || !strings.Contains(f.Origin.Detail, want.Detail) {
			t.Errorf("%s: got %+v, want %+v", path, f.Origin, want)
		}
		if f.Program != strings.HasSuffix(path, ".exe") {
			t.Errorf("%s: program = %v", path, f.Program)
		}
	}
}
