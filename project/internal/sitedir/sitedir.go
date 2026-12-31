// Package sitedir 保证文件操作不越出网站目录。
package sitedir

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

// Open 打开 path 所在的网站目录，rel 是其中的相对路径。之后的操作都应通过 root 进行，
// 即使攻击者把中间目录换成链接，也碰不到网站目录以外的文件。
func Open(dirs []string, path string) (root *os.Root, rel string, err error) {
	for _, dir := range dirs {
		real, err := filepath.EvalSymlinks(dir)
		if err != nil {
			continue
		}
		for _, base := range []string{real, filepath.Clean(dir)} { // 路径可能写成链接，也可能写成实际位置
			rel, err := filepath.Rel(base, path)
			if err != nil || rel == "." || !filepath.IsLocal(rel) {
				continue
			}
			root, err := os.OpenRoot(real)
			if err != nil {
				return nil, "", fmt.Errorf("打开网站目录失败：%w", err)
			}
			return root, rel, nil
		}
	}
	return nil, "", errors.New("文件不在 agent.site_dirs 填写的网站目录中")
}

// InUpload 判断文件是否位于上传目录。
func InUpload(path string) bool {
	parts := strings.FieldsFunc(strings.ToLower(filepath.Dir(path)), func(r rune) bool { return r == '/' || r == filepath.Separator })
	return slices.ContainsFunc(parts, func(p string) bool { return slices.Contains(uploadDirs, p) })
}
