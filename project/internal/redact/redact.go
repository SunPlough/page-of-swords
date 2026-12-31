// Package redact 遮盖命令行和网址中的敏感信息。只能识别常见写法。
package redact

import (
	"net/url"
	"regexp"
	"strings"
)

const mask = "***"

var secrets = []*regexp.Regexp{
	// --password=x、token: x、MYSQL_PWD=x
	regexp.MustCompile(`(?i)([\w-]*(?:password|passwd|pwd|passphrase|secret|token|api[-_]?key|access[-_]?key)["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s&;"']+)`),
	// --password x
	regexp.MustCompile(`(?i)(\s--?(?:password|passwd|pwd|passphrase|secret|token|api[-_]?key)\s+)("[^"]*"|'[^']*'|[^\s;&|]+)`),
	// mysql -px、mysqldump -px
	regexp.MustCompile(`(?i)(\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^;&|]*?\s-p)("[^"]*"|'[^']*'|[^\s;&|"']+)`),
	// curl -u user:x
	regexp.MustCompile(`(\s(?:-u|--user)[\s=]*["']?[^\s:"']+:)([^\s"']+)`),
	// https://user:x@host
	regexp.MustCompile(`(://[^\s/:@]*:)([^\s/@]+)(@)`),
	// Authorization: Bearer x
	regexp.MustCompile(`(?i)(\b(?:bearer|basic)\s+)([\w.~+/=-]{8,})`),
}

// Command 遮盖命令行中的密码和令牌。
func Command(s string) string {
	for _, re := range secrets {
		s = re.ReplaceAllString(s, "${1}"+mask+"${3}")
	}
	return s
}

// privateParam 匹配可能含有密钥或个人信息的参数名。
var privateParam = regexp.MustCompile(`(?i)pass|pwd|token|secret|key|auth|sess|sid|code|sign|ticket|phone|mobile|mail|card|user|name|addr|openid`)

// URL 遮盖网址参数中的密钥和个人信息，保留其他参数，因为它们可能是攻击的证据。
func URL(raw string) string {
	path, query, ok := strings.Cut(raw, "?")
	if !ok {
		return raw
	}
	params := strings.Split(query, "&")
	for i, p := range params {
		name, value, hasValue := strings.Cut(p, "=")
		if decoded, err := url.QueryUnescape(name); err == nil {
			name = decoded
		}
		if hasValue && value != "" && privateParam.MatchString(name) {
			params[i] = p[:strings.Index(p, "=")+1] + mask
		}
	}
	return path + "?" + strings.Join(params, "&")
}
