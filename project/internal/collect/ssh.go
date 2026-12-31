package collect

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// 用户名由对方填写，可能故意写成 "x from 1.1.1.1 port 1"。前面的 .* 会尽量多匹配，保证取到的是最后的真实地址。
var sshLogin = regexp.MustCompile(`: (?:(Accepted|Failed) \S+ for (?:invalid user )?(.*) from|Connection (?:closed|reset) by (?:authenticating|invalid) user (.*)) (\S+) port \d+`)

// parseSSH 解析 journalctl 以 short-unix 格式输出的一行 sshd 日志。
func parseSSH(line string) (Login, bool) {
	stamp, rest, _ := strings.Cut(strings.TrimSpace(line), " ")
	seconds, err := strconv.ParseFloat(stamp, 64)
	m := sshLogin.FindStringSubmatch(rest)
	if err != nil || m == nil {
		return Login{}, false
	}
	ip, ok := remoteIP(m[4])
	return Login{Time: time.Unix(int64(seconds), 0), User: m[2] + m[3], IP: ip, OK: m[1] == "Accepted"}, ok
}
