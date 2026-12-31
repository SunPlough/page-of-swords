// Package hostfile 打开本机任意位置的文件，防止被链接引向别处。
package hostfile

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// uploadDirs 是常见的上传目录名，正常情况下不应出现脚本。
var uploadDirs = []string{"upload", "uploads", "uploadfile", "uploadfiles", "attachment", "attachments", "userfiles"}

// Open 打开 path 所在的目录，rel 是文件在 root 中的相对路径。之后的操作都应通过 root 进行，
// 即使攻击者随后把中间目录换成链接，也碰不到别处的文件。
//
// 位于网站目录中的文件，root 是网站目录；其他文件的 root 是它的上一级目录，路径中不能有链接。
func Open(siteDirs []string, path string) (root *os.Root, rel string, err error) {
	if site, rel, ok := inSite(siteDirs, path); ok {
		root, err := os.OpenRoot(site)
		if err != nil {
			return nil, "", fmt.Errorf("打开网站目录失败：%w", err)
		}
		return root, rel, nil
	}
	if err := Check(path); err != nil {
		return nil, "", err
	}
	path = filepath.Clean(path)
	dir := filepath.Dir(path)
	if dir == path {
		return nil, "", errors.New("需要填写文件，不能是磁盘根目录")
	}
	root, err = os.OpenRoot(dir)
	if err != nil {
		return nil, "", fmt.Errorf("打开目录失败：%w", err)
	}
	real, err := realDir(root)
	if err == nil && !samePath(real, dir) {
		err = fmt.Errorf("路径中含有链接，实际位置是 %s", filepath.Join(real, filepath.Base(path)))
	}
	if err != nil {
		root.Close()
		return nil, "", err
	}
	return root, filepath.Base(path), nil
}

// realDir 向系统查询已打开的目录的实际位置。先打开再查询，中途更换链接也骗不过去。
func realDir(root *os.Root) (string, error) {
	dir, err := root.Open(".")
	if err != nil {
		return "", fmt.Errorf("打开目录失败：%w", err)
	}
	defer dir.Close()
	real, err := realPath(dir)
	if err != nil {
		return "", fmt.Errorf("确认目录位置失败：%w", err)
	}
	return real, nil
}

// InSite 判断文件是否位于网站目录中。
func InSite(siteDirs []string, path string) bool {
	_, _, ok := inSite(siteDirs, path)
	return ok
}

func inSite(siteDirs []string, path string) (site, rel string, ok bool) {
	for _, dir := range siteDirs {
		real, err := filepath.EvalSymlinks(dir)
		if err != nil {
			continue
		}
		for _, base := range []string{real, filepath.Clean(dir)} { // 路径可能写成链接，也可能写成实际位置
			if rel, err := filepath.Rel(base, path); err == nil && rel != "." && filepath.IsLocal(rel) {
				return real, rel, true
			}
		}
	}
	return "", "", false
}

// InUpload 判断文件是否位于上传目录。
func InUpload(path string) bool {
	parts := strings.FieldsFunc(strings.ToLower(filepath.Dir(path)), func(r rune) bool { return r == '/' || r == filepath.Separator })
	return slices.ContainsFunc(parts, func(p string) bool { return slices.Contains(uploadDirs, p) })
}
