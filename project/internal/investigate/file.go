package investigate

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/hostfile"
)

const maxContentRead = 2 << 20

// File 是对一个文件的检查结果。只说明特征，不包含内容，因为里面可能有密码。
type File struct {
	Path       string    `json:"path"`
	Size       int64     `json:"size"`
	ModifiedAt time.Time `json:"modified_at"`
	// CreatedAt 是文件在磁盘上出现的时间，比修改时间更难伪造。系统不支持时为零值。
	CreatedAt time.Time `json:"created_at,omitzero"`
	// Alone 表示同一目录中的文件大多更早就存在，它是单独出现的。网站部署和更新通常会同时写入一批文件。
	Alone    bool `json:"appeared_alone"`
	InSite   bool `json:"in_site_dir"`
	InUpload bool `json:"in_upload_dir"`
	// Program 表示内容是 Windows 或 Linux 的可执行程序，与扩展名无关。
	Program bool   `json:"program"`
	Origin  Origin `json:"origin"`
	// Signs 是网页后门的特征。没有特征不代表一定安全。
	Signs []string `json:"signs"`
}

// InspectFile 在本机检查一个文件的来源、出现时间和网页后门特征。
func InspectFile(ctx context.Context, siteDirs []string, path string) (File, error) {
	root, rel, err := hostfile.Open(siteDirs, path)
	if err != nil {
		return File{}, err
	}
	defer root.Close()
	info, err := root.Lstat(rel)
	if err != nil {
		return File{}, fmt.Errorf("读取文件失败：%w", err)
	}
	if !info.Mode().IsRegular() {
		return File{}, errors.New("只能检查普通文件，目录请用 list_files 查看")
	}
	f, err := root.Open(rel)
	if err != nil {
		return File{}, fmt.Errorf("读取文件失败：%w", err)
	}
	defer f.Close()
	content, err := io.ReadAll(io.LimitReader(f, maxContentRead))
	if err != nil {
		return File{}, fmt.Errorf("读取文件失败：%w", err)
	}
	created, alone := appearance(root, rel)
	return File{
		Path: path, Size: info.Size(), ModifiedAt: info.ModTime().Truncate(time.Second), CreatedAt: created, Alone: alone,
		InSite: hostfile.InSite(siteDirs, path), InUpload: hostfile.InUpload(path),
		Program: isProgram(content), Origin: FileOrigin(ctx, path, f), Signs: webshellSigns(path, content),
	}, nil
}

func isProgram(content []byte) bool {
	return bytes.HasPrefix(content, []byte("MZ")) || bytes.HasPrefix(content, []byte("\x7fELF"))
}

// appearance 返回文件出现的时间，以及它是不是单独出现的。无法比较时视为不是。
func appearance(root *os.Root, rel string) (created time.Time, alone bool) {
	dir, err := root.Open(filepath.Dir(rel))
	if err != nil {
		return time.Time{}, false
	}
	defer dir.Close()
	info, err := root.Lstat(rel)
	if err != nil {
		return time.Time{}, false
	}
	created = createdAt(dir, info)
	entries, err := dir.ReadDir(1000)
	if err != nil || created.IsZero() {
		return created, false
	}
	older, together := 0, 0
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil || entry.Name() == filepath.Base(rel) || !entry.Type().IsRegular() {
			continue
		}
		switch at := createdAt(dir, info); {
		case at.Before(created.Add(-time.Hour)):
			older++
		case at.Before(created.Add(time.Hour)):
			together++
		}
	}
	return created, older > 0 && together <= 2
}
