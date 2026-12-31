package investigate

import (
	"bytes"
	"path/filepath"
	"regexp"
	"strings"
)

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

// webshellSigns 查找网页后门的特征。
func webshellSigns(path string, content []byte) []string {
	found := []string{}
	for _, sign := range scriptSigns {
		if sign.pattern.Match(content) {
			found = append(found, sign.name)
		}
	}
	if hidesScript(path, content) {
		found = append(found, "伪装成图片的 PHP 脚本")
	}
	return found
}

func hidesScript(path string, content []byte) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".jpg", ".jpeg", ".png", ".gif", ".webp", ".ico":
		return bytes.Contains(content, []byte("<?php"))
	}
	return false
}
