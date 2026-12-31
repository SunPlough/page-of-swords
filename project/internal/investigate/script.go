package investigate

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/sitedir"
)

const maxScriptRead = 2 << 20

// Script 是对一个脚本的检查结果。只说明特征，不包含内容，因为源代码里可能有数据库密码。
type Script struct {
	Path       string    `json:"path"`
	Size       int64     `json:"size"`
	ModifiedAt time.Time `json:"modified_at"`
	// CreatedAt 是文件在磁盘上出现的时间，比修改时间更难伪造。系统不支持时为零值。
	CreatedAt time.Time `json:"created_at,omitzero"`
	// Alone 表示同一目录中的文件大多更早就存在，它是单独出现的。网站部署和更新通常会同时写入一批文件。
	Alone    bool `json:"appeared_alone"`
	InUpload bool `json:"in_upload_dir"`
	// Signs 是网页后门的特征。没有特征不代表一定安全。
	Signs []string `json:"signs"`
}

var scriptSigns = []struct {
	name    string
	pattern *regexp.Regexp
}{
	{"直接执行请求中的内容", regexp.MustCompile(`(?is)\b(eval|assert|system|exec|shell_exec|passthru|popen|proc_open|create_function)\s*\([^;]{0,200}\$_(GET|POST|REQUEST|COOKIE|SERVER)`)},
	{"把请求中的内容当作函数调用", regexp.MustCompile(`(?i)\$_(GET|POST|REQUEST|COOKIE)\s*\[[^\]]{1,40}\]\s*\(|\$\w+\s*\(\s*@?\$_(GET|POST|REQUEST|COOKIE)\s*\[`)},
	{"执行解码后的内容", regexp.MustCompile(`(?i)\b(eval|assert|create_function)\s*\(\s*@?(base64_decode|gzinflate|gzuncompress|str_rot13|hex2bin|strrev|openssl_decrypt)\b`)},
	{"执行请求正文", regexp.MustCompile(`(?is)\b(eval|assert)\s*\([^;]{0,80}php://input`)},
	{"JSP 执行请求中的命令", regexp.MustCompile(`(?is)(getRuntime\(\)\s*\.exec|new\s+ProcessBuilder)\s*\([^;]{0,200}getParameter|defineClass\s*\([^;]{0,200}(getParameter|getReader|getAttribute)`)},
	{"ASP 执行请求中的内容", regexp.MustCompile(`(?is)\b(eval|execute|executeglobal)\s*\(?\s*request\b|(Process\.Start|ProcessStartInfo)\s*\([^;]{0,200}Request`)},
}

// InspectScript 在本机检查网站目录中的一个脚本是否带有网页后门的特征。
func InspectScript(siteDirs []string, path string) (Script, error) {
	root, rel, err := sitedir.Open(siteDirs, path)
	if err != nil {
		return Script{}, err
	}
	defer root.Close()
	info, err := root.Lstat(rel)
	if err != nil {
		return Script{}, fmt.Errorf("读取文件失败：%w", err)
	}
	if !info.Mode().IsRegular() {
		return Script{}, errors.New("只能检查普通文件")
	}
	f, err := root.Open(rel)
	if err != nil {
		return Script{}, fmt.Errorf("读取文件失败：%w", err)
	}
	defer f.Close()
	content, err := io.ReadAll(io.LimitReader(f, maxScriptRead))
	if err != nil {
		return Script{}, fmt.Errorf("读取文件失败：%w", err)
	}
	s := Script{
		Path: path, Size: info.Size(), ModifiedAt: info.ModTime().Truncate(time.Second),
		CreatedAt: createdAt(f), InUpload: sitedir.InUpload(path), Signs: []string{},
	}
	s.Alone = appearedAlone(root, rel, s.CreatedAt)
	for _, sign := range scriptSigns {
		if sign.pattern.Match(content) {
			s.Signs = append(s.Signs, sign.name)
		}
	}
	if hidesScript(path, content) {
		s.Signs = append(s.Signs, "伪装成图片的 PHP 脚本")
	}
	return s, nil
}

// appearedAlone 比较同一目录中其他文件出现的时间。无法比较时返回 false。
func appearedAlone(root *os.Root, rel string, created time.Time) bool {
	dir, err := root.Open(filepath.Dir(rel))
	if err != nil || created.IsZero() {
		return false
	}
	defer dir.Close()
	entries, err := dir.ReadDir(1000)
	if err != nil {
		return false
	}
	older, together := 0, 0
	for _, entry := range entries {
		if entry.Name() == filepath.Base(rel) || !entry.Type().IsRegular() {
			continue
		}
		f, err := root.Open(filepath.Join(filepath.Dir(rel), entry.Name()))
		if err != nil {
			continue
		}
		switch at := createdAt(f); {
		case at.Before(created.Add(-time.Hour)):
			older++
		case at.Before(created.Add(time.Hour)):
			together++
		}
		f.Close()
	}
	return older > 0 && together <= 2
}

func hidesScript(path string, content []byte) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".jpg", ".jpeg", ".png", ".gif", ".webp", ".ico":
		return strings.Contains(string(content), "<?php")
	}
	return false
}
