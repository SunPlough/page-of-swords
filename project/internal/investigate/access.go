package investigate

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/redact"
)

const (
	maxLogRead  = 64 << 20 // 每个日志文件最多读取末尾的 64 MB
	maxRequests = 100
	maxVisitors = 30
	maxURL      = 300
)

// AccessQuery 是查询访问日志的条件。
type AccessQuery struct {
	Since time.Time
	IP    string // 只看这个来源，留空表示不限
	Path  string // 网址中包含的文字，留空表示不限
}

// Visitor 汇总一个来源 IP 的请求。
type Visitor struct {
	IP         string `json:"ip"`
	Requests   int    `json:"requests"`
	Errors     int    `json:"errors"`     // 状态码为 4xx 或 5xx 的请求
	Suspicious int    `json:"suspicious"` // 带有可疑特征的请求
	Normal     int    `json:"normal"`     // 成功且没有可疑特征的请求
}

// AccessReport 是访问日志的查询结果。
type AccessReport struct {
	Files    []string  `json:"files"`
	Total    int       `json:"total"`
	Visitors []Visitor `json:"visitors"`
	// Requests 是最近的请求。没有指定 IP 和路径时，只包含可疑的请求。
	Requests []Request `json:"requests"`
	// Untimed 是没有记录时间的请求数，它们可能早于查询的时间范围。
	Untimed int `json:"untimed,omitempty"`
	// Unparsed 是格式无法识别的行数，Truncated 表示日志太大，只读取了末尾。
	Unparsed  int  `json:"unparsed,omitempty"`
	Truncated bool `json:"truncated,omitempty"`
}

// commonLogs 是没有填写日志位置时尝试的常见位置。
var commonLogs = []string{
	"/var/log/nginx/*access*log", "/var/log/apache2/*access*log", "/var/log/httpd/*access*log",
	"/www/wwwlogs/*.log", // 宝塔面板
	`C:\inetpub\logs\LogFiles\*\*.log`,
}

// AccessLog 查询访问日志。locations 是日志文件或目录，留空则尝试常见位置。
func AccessLog(ctx context.Context, locations []string, q AccessQuery) (AccessReport, error) {
	files, err := logFiles(locations, q.Since)
	if err != nil {
		return AccessReport{}, err
	}
	r := AccessReport{Files: files, Visitors: []Visitor{}, Requests: []Request{}}
	visitors := map[string]*Visitor{}
	for _, path := range files {
		if err := r.read(ctx, path, q, visitors); err != nil {
			return AccessReport{}, fmt.Errorf("读取访问日志失败：%w", err)
		}
	}
	for _, v := range visitors {
		r.Visitors = append(r.Visitors, *v)
	}
	slices.SortFunc(r.Visitors, func(a, b Visitor) int {
		return cmp.Or(cmp.Compare(b.Suspicious, a.Suspicious), cmp.Compare(b.Requests, a.Requests), cmp.Compare(a.IP, b.IP))
	})
	r.Visitors = r.Visitors[:min(len(r.Visitors), maxVisitors)]
	return r, nil
}

func logFiles(locations []string, since time.Time) ([]string, error) {
	if len(locations) == 0 {
		for _, pattern := range commonLogs {
			found, _ := filepath.Glob(pattern)
			locations = append(locations, found...)
		}
		if len(locations) == 0 {
			return nil, errors.New("没有找到访问日志，请在配置的 agent.access_logs 中填写日志文件或目录")
		}
	}
	files := []string{}
	for _, location := range locations {
		err := filepath.WalkDir(location, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := os.Stat(path)
			if err != nil || info.IsDir() || strings.HasSuffix(path, ".gz") || strings.Contains(filepath.Base(path), "error") {
				return nil
			}
			if info.ModTime().After(since) {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("读取访问日志失败：%w", err)
		}
	}
	return files, nil
}

func (r *AccessReport) read(ctx context.Context, path string, q AccessQuery, visitors map[string]*Visitor) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var iis w3c
	head := bufio.NewReader(f)
	for range 10 { // IIS 的列名在文件开头，跳到末尾之前要先读到它
		line, err := head.ReadString('\n')
		if err != nil || iis.header(strings.TrimSpace(line)) {
			break
		}
	}
	size, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return err
	}
	if _, err := f.Seek(max(0, size-maxLogRead), io.SeekStart); err != nil {
		return err
	}
	lines := bufio.NewScanner(io.LimitReader(f, maxLogRead))
	lines.Buffer(nil, 1<<20)
	if size > maxLogRead {
		r.Truncated = true
		lines.Scan() // 第一行可能不完整
	}
	for lines.Scan() {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		line := lines.Text()
		if iis.header(line) || strings.HasPrefix(line, "#") || line == "" {
			continue
		}
		request, ok := parseCombined(line)
		if !ok && iis.columns != nil {
			request, ok = iis.parse(line)
		}
		if !ok {
			request, ok = parseUvicorn(line)
		}
		if !ok {
			r.Unparsed++
			continue
		}
		r.add(request, q, visitors)
	}
	return lines.Err()
}

func (r *AccessReport) add(request Request, q AccessQuery, visitors map[string]*Visitor) {
	if !request.Time.IsZero() && request.Time.Before(q.Since) || q.IP != "" && request.IP != q.IP || !strings.Contains(request.URL, q.Path) {
		return
	}
	r.Total++
	if request.Time.IsZero() {
		r.Untimed++
	}
	v := visitors[request.IP]
	if v == nil {
		v = &Visitor{IP: request.IP}
		visitors[request.IP] = v
	}
	v.Requests++
	if request.Status >= 400 {
		v.Errors++
	}
	request.Signs = signs(request.URL)
	if len(request.Signs) > 0 {
		v.Suspicious++
	} else if request.Status < 400 {
		v.Normal++
	}
	if len(request.Signs) == 0 && q.IP == "" && q.Path == "" {
		return
	}
	request.URL = redact.URL(request.URL)
	if text := []rune(request.URL); len(text) > maxURL {
		request.URL = string(text[:maxURL]) + "…"
	}
	r.Requests = append(r.Requests, request)
	if len(r.Requests) > maxRequests {
		r.Requests = r.Requests[1:]
	}
}
