package monitor

import (
	"context"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// File 是网站目录中的一个文件。
type File struct {
	Path       string    `json:"path"`
	Size       int64     `json:"size"`
	ModifiedAt time.Time `json:"modified_at"`
}

// 能被网站服务器执行，或能改变执行方式的文件。
var (
	scriptExts  = []string{"php", "php3", "php5", "php7", "phtml", "phar", "asp", "aspx", "ashx", "asmx", "jsp", "jspx", "cgi", "pl", "py", "sh", "exe", "dll"}
	scriptNames = []string{".htaccess", ".user.ini", "web.config"}
	skippedDirs = []string{".git", "node_modules"}
)

// RecentScripts 找出网站目录中在 since 之后修改过的脚本，最新的排在前面。
// unreadable 是没有权限读取的目录或文件数量。
func RecentScripts(ctx context.Context, dirs []string, since time.Time) (files []File, unreadable int, err error) {
	for _, dir := range dirs {
		root, err := filepath.EvalSymlinks(dir) // 网站目录常常是指向当前版本的链接
		if err != nil {
			return nil, 0, fmt.Errorf("打开网站目录失败：%w", err)
		}
		err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if err != nil {
				unreadable++
				return nil
			}
			if entry.IsDir() && slices.Contains(skippedDirs, entry.Name()) {
				return fs.SkipDir
			}
			if !entry.Type().IsRegular() || !isScript(entry.Name()) {
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				unreadable++
				return nil
			}
			if info.ModTime().After(since) {
				files = append(files, File{path, info.Size(), info.ModTime().Truncate(time.Second)})
			}
			return nil
		})
		if err != nil {
			return nil, 0, err
		}
	}
	slices.SortFunc(files, func(a, b File) int { return b.ModifiedAt.Compare(a.ModifiedAt) })
	return files, unreadable, nil
}

// isScript 检查文件名中的每一段后缀，因为 a.php.jpg 在配置不当时也会被执行。
func isScript(name string) bool {
	name = strings.ToLower(name)
	if slices.Contains(scriptNames, name) {
		return true
	}
	return slices.ContainsFunc(strings.Split(name, ".")[1:], func(ext string) bool {
		return slices.Contains(scriptExts, ext)
	})
}
