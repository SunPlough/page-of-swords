package investigate

import (
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Request 是访问日志中的一条请求。
type Request struct {
	Time   time.Time `json:"time,omitzero"` // 有的日志不记录时间
	IP     string    `json:"ip"`
	Method string    `json:"method"`
	URL    string    `json:"url"`
	Status int       `json:"status"`
	// Signs 是请求中的可疑特征。
	Signs []string `json:"signs,omitempty"`
}

// combined 匹配 Nginx 和 Apache 默认的日志格式。
var combined = regexp.MustCompile(`^(\S+) .*?\[([^\]]+)\] "(\S+) ((?:[^"\\]|\\.)*?)(?: HTTP/[\d.]+)?" (\d{3}) `)

func parseCombined(line string) (Request, bool) {
	m := combined.FindStringSubmatch(line)
	if m == nil {
		return Request{}, false
	}
	at, err := time.Parse("02/Jan/2006:15:04:05 -0700", m[2])
	ip, ipErr := netip.ParseAddr(m[1])
	if err != nil || ipErr != nil {
		return Request{}, false
	}
	status, _ := strconv.Atoi(m[5])
	return Request{Time: at, IP: ip.Unmap().String(), Method: m[3], URL: m[4], Status: status}, true
}

// uvicorn 匹配 Python 网站常用的 Uvicorn 日志，它默认不记录时间。
var uvicorn = regexp.MustCompile(`^INFO:\s+(\S+):\d+ - "(\S+) (.*?)(?: HTTP/[\d.]+)?" (\d{3})\b`)

func parseUvicorn(line string) (Request, bool) {
	m := uvicorn.FindStringSubmatch(line)
	if m == nil {
		return Request{}, false
	}
	ip, err := netip.ParseAddr(strings.Trim(m[1], "[]"))
	if err != nil {
		return Request{}, false
	}
	status, _ := strconv.Atoi(m[4])
	return Request{IP: ip.Unmap().String(), Method: m[2], URL: m[3], Status: status}, true
}

// w3c 解析 IIS 的日志。列的顺序由文件中的 #Fields 行决定，时间是 UTC。
type w3c struct {
	columns map[string]int
}

func (w *w3c) header(line string) bool {
	fields, ok := strings.CutPrefix(line, "#Fields: ")
	if ok {
		w.columns = map[string]int{}
		for i, name := range strings.Fields(fields) {
			w.columns[name] = i
		}
	}
	return ok
}

func (w *w3c) parse(line string) (Request, bool) {
	values := strings.Fields(line)
	get := func(name string) string {
		if i, ok := w.columns[name]; ok && i < len(values) && values[i] != "-" {
			return values[i]
		}
		return ""
	}
	at, err := time.Parse(time.DateTime, get("date")+" "+get("time"))
	ip, ipErr := netip.ParseAddr(get("c-ip"))
	if err != nil || ipErr != nil {
		return Request{}, false
	}
	target := get("cs-uri-stem")
	if query := get("cs-uri-query"); query != "" {
		target += "?" + query
	}
	status, _ := strconv.Atoi(get("sc-status"))
	return Request{Time: at.Local(), IP: ip.Unmap().String(), Method: get("cs-method"), URL: target, Status: status}, true
}

// 请求中常见的攻击特征。只说明有人尝试，不代表攻击成功。
var requestSigns = []struct {
	name    string
	pattern *regexp.Regexp
}{
	{"路径穿越", regexp.MustCompile(`\.\./|\.\.\\`)},
	{"SQL 注入", regexp.MustCompile(`(?i)\bunion\b.{1,20}\bselect\b|information_schema|\b(sleep|benchmark|updatexml|extractvalue)\s*\(|xp_cmdshell|'\s*(or|and)\s+['\d]`)},
	{"命令执行", regexp.MustCompile("(?i)[;|&`]\\s*(id|whoami|cat|wget|curl|bash|sh|powershell|cmd|certutil)\\b|\\$\\((id|whoami|curl|wget)|/bin/(ba)?sh|\\$\\{jndi:|invokefunction")},
	{"执行请求中的代码", regexp.MustCompile(`(?i)php://(input|filter)|data://text|auto_prepend_file|\b(eval|assert|system)\s*\(|eval-stdin\.php`)},
	{"探测敏感文件", regexp.MustCompile(`(?i)/\.(env|git|svn|aws|ssh)\b|/etc/passwd|wp-config\.php[.~]|\.(sql|bak)(\.gz|\.zip)?$`)},
	{"探测后门", regexp.MustCompile(`(?i)/(shell|cmd|c99|r57|wso|webshell|b374k|alfa)\d*\.(php|jspx?|aspx?)`)},
	{"访问上传目录中的脚本", regexp.MustCompile(`(?i)/(uploads?|uploadfiles?|attachments?|userfiles)/[^?]*\.(php\d?|phtml|phar|jspx?|aspx?|ashx)\b`)},
}

func signs(target string) []string {
	for range 2 { // 攻击者常用两次编码绕过检查
		decoded, err := url.QueryUnescape(target)
		if err != nil {
			break
		}
		target = decoded
	}
	var found []string
	for _, s := range requestSigns {
		if s.pattern.MatchString(target) {
			found = append(found, s.name)
		}
	}
	return found
}
