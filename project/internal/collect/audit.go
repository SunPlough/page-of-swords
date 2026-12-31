package collect

import (
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// 本文件解析 Linux audit 记录。解析与平台无关，因此在 Windows 上也能测试。

// auditKey 是 audit 规则的标记，用来区分我们的规则和系统中已有的规则。
const auditKey = "page-of-swords"

// audit 消息的类型，见 linux/audit.h。
const (
	auditUserLogin = 1112
	auditSyscall   = 1300
	auditExecve    = 1309
	auditEnd       = 1320
)

// maxPending 限制同时等待拼接的记录数。正常情况下一条记录的各部分会连续到达。
const maxPending = 256

var auditHeader = regexp.MustCompile(`^audit\((\d+)\.(\d+):(\d+)\): ?`)

// auditParser 把分成多条消息的 audit 记录拼接起来。
type auditParser struct {
	pending map[string]*pendingExec
}

type pendingExec struct {
	start Start
	ours  bool // 由我们的规则产生，且启动成功
	args  string
}

// add 处理一条消息，记录完整时返回 true。
func (p *auditParser) add(kind uint16, text string) (Record, bool) {
	m := auditHeader.FindStringSubmatch(text)
	if m == nil {
		return Record{}, false
	}
	seconds, _ := strconv.ParseInt(m[1], 10, 64)
	millis, _ := strconv.ParseInt(m[2], 10, 64)
	t := time.Unix(seconds, millis*int64(time.Millisecond))
	body, serial := text[len(m[0]):], m[3]

	switch kind {
	case auditUserLogin:
		l, ok := parseAuditLogin(body, t)
		return Record{Login: l}, ok
	case auditSyscall:
		f := auditFields(body)
		if !strings.Contains(f["key"], auditKey) || f["success"] != "yes" {
			return Record{}, false
		}
		e := p.get(serial)
		e.ours = true
		e.start = Start{Time: t, Path: f["exe"]}
		e.start.PID, _ = strconv.Atoi(f["pid"])
		e.start.PPID, _ = strconv.Atoi(f["ppid"])
	case auditExecve:
		p.get(serial).args += " " + body
	case auditEnd:
		e := p.pending[serial]
		delete(p.pending, serial)
		if e == nil || !e.ours {
			return Record{}, false
		}
		e.start.Command = auditCommand(e.args)
		return Record{Start: &e.start}, true
	}
	if len(p.pending) > maxPending {
		clear(p.pending)
		return Record{Problem: "audit 记录不完整，丢弃了一部分"}, true
	}
	return Record{}, false
}

func (p *auditParser) get(serial string) *pendingExec {
	if p.pending == nil {
		p.pending = map[string]*pendingExec{}
	}
	e := p.pending[serial]
	if e == nil {
		e = &pendingExec{}
		p.pending[serial] = e
	}
	return e
}

// auditFields 解析 name=value 形式的内容。含有空格或特殊字符的值由内核写成十六进制，因此可以按空格切分。
func auditFields(s string) map[string]string {
	fields := map[string]string{}
	for _, part := range strings.Fields(s) {
		name, value, ok := strings.Cut(part, "=")
		if ok {
			fields[name] = auditValue(name, value)
		}
	}
	return fields
}

// auditValue 还原一个值：带引号的是原文，不带引号的文本是十六进制，其余是数字等普通内容。
func auditValue(name, value string) string {
	if v, ok := strings.CutPrefix(value, `"`); ok {
		return strings.TrimSuffix(v, `"`)
	}
	isText := name == "exe" || name == "key" || name == "acct" || auditArg.MatchString(name)
	if raw, err := hex.DecodeString(value); isText && err == nil {
		return string(raw)
	}
	return value
}

var auditArg = regexp.MustCompile(`^a\d+(\[\d+\])?$`)

// auditCommand 按顺序拼接参数。很长的参数会被拆成 a1[0]、a1[1] 等多段。
func auditCommand(s string) string {
	f := auditFields(s)
	argc, _ := strconv.Atoi(f["argc"])
	var args []string
	for i := range min(argc, len(f)) {
		name := fmt.Sprintf("a%d", i)
		arg, ok := f[name]
		for j := 0; !ok; j++ {
			part, more := f[fmt.Sprintf("%s[%d]", name, j)]
			if !more {
				break
			}
			arg += part
		}
		args = append(args, arg)
	}
	return strings.Join(args, " ")
}

// parseAuditLogin 解析登录程序写入的记录，内容在 msg='...' 中。
func parseAuditLogin(body string, t time.Time) (*Login, bool) {
	_, msg, ok := strings.Cut(body, "msg='")
	if !ok {
		return nil, false
	}
	f := auditFields(strings.TrimRight(msg, "'\n\x00"))
	ip, ok := remoteIP(f["addr"])
	if !ok {
		return nil, false
	}
	user := f["acct"]
	if user == "" {
		user = f["id"] // 登录成功时只记录用户编号
	}
	return &Login{Time: t, User: user, IP: ip, OK: f["res"] == "success"}, true
}
