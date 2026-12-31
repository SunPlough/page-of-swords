package investigate

import (
	"context"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
)

// SensitiveFile 是不应放在网站目录中的文件，访客可能直接下载到它。
type SensitiveFile struct {
	Path string `json:"path"`
	Why  string `json:"why"`
}

var sensitiveNames = []struct {
	why     string
	pattern *regexp.Regexp
}{
	{"配置文件，可能含有密码", regexp.MustCompile(`(?i)^\.env(\..+)?$|^\.(htpasswd|npmrc|my\.cnf)$|^wp-config\.php[.~].*`)},
	{"数据库备份", regexp.MustCompile(`(?i)\.sql(\.(gz|zip|bz2|xz))?$|\.(mdb|sqlite3?|dump)$`)},
	{"备份或压缩包，可能含有源代码", regexp.MustCompile(`(?i)\.(zip|rar|7z|tar|tgz|tar\.gz|tar\.bz2|bak|old|swp)$`)},
	{"私钥", regexp.MustCompile(`(?i)^id_(rsa|ed25519|ecdsa)$|\.(pem|key|pfx|p12)$`)},
}

// SensitiveFiles 查找网站目录中的敏感文件，最多返回 limit 个。
func SensitiveFiles(ctx context.Context, siteDirs []string, limit int) ([]SensitiveFile, error) {
	found := []SensitiveFile{}
	for _, dir := range siteDirs {
		root, err := filepath.EvalSymlinks(dir)
		if err != nil {
			return nil, fmt.Errorf("打开网站目录失败：%w", err)
		}
		err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			switch {
			case ctx.Err() != nil:
				return ctx.Err()
			case len(found) >= limit:
				return fs.SkipAll
			case err != nil:
				return nil // 没有权限的目录跳过
			case entry.IsDir() && (entry.Name() == ".git" || entry.Name() == ".svn"):
				found = append(found, SensitiveFile{path, "版本库，可以还原出全部源代码"})
				return fs.SkipDir
			case entry.IsDir() && (entry.Name() == "node_modules" || entry.Name() == "vendor"):
				return fs.SkipDir
			case entry.IsDir():
				return nil
			}
			for _, s := range sensitiveNames {
				if s.pattern.MatchString(entry.Name()) {
					found = append(found, SensitiveFile{path, s.why})
					break
				}
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return found, nil
}
