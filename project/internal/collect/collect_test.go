package collect

import (
	"strings"
	"testing"
	"time"
)

const startXML = `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{54849625-5478-4994-a5ba-3e3b0328c30d}'/><EventID>4688</EventID><Version>2</Version><Level>0</Level><TimeCreated SystemTime='2026-12-31T06:03:41.1234567Z'/><EventRecordID>9001</EventRecordID><Channel>Security</Channel></System><EventData><Data Name='SubjectUserName'>WEB$</Data><Data Name='NewProcessId'>0x1a2c</Data><Data Name='NewProcessName'>C:\Windows\System32\cmd.exe</Data><Data Name='ProcessId'>0x3e8</Data><Data Name='CommandLine'>CMD</Data><Data Name='ParentProcessName'>C:\Windows\System32\inetsrv\w3wp.exe</Data></EventData></Event>`

func TestParseStartEvent(t *testing.T) {
	r := parseEvent(strings.Replace(startXML, "CMD", `cmd.exe /c &quot;whoami &amp; dir&quot;`, 1))
	if r.Start == nil || r.Problem != "" {
		t.Fatalf("应解析出程序启动：%+v", r)
	}
	want := Start{
		Time: time.Date(2026, 12, 31, 6, 3, 41, 123456700, time.UTC),
		PID:  0x1a2c, PPID: 1000,
		Path: `C:\Windows\System32\cmd.exe`, Parent: `C:\Windows\System32\inetsrv\w3wp.exe`,
		Command: `cmd.exe /c "whoami & dir"`,
	}
	if *r.Start != want || r.Cursor != "9001" {
		t.Errorf("got %+v %s", *r.Start, r.Cursor)
	}
}

// 攻击者可以在命令行里放入控制字符，记录仍要能解析。
func TestParseEventWithControlCharacters(t *testing.T) {
	for _, bad := range []string{"\x01", "\x1f", "\uffff", "&#1;", "&#x1;", "&#x1F;", "&#31;", "&#xFFFE;", "&#0;"} {
		r := parseEvent(strings.Replace(startXML, "CMD", "cmd /c who"+bad+"ami", 1))
		if r.Start == nil || r.Start.Command != "cmd /c who?ami" {
			t.Errorf("%q：got %+v", bad, r)
		}
	}
	for _, good := range []string{"&#9;", "&#x41;", "&#65;", "&#x4e2d;"} {
		if illegalXML.MatchString(good) {
			t.Errorf("%q 是合法内容，不应替换", good)
		}
	}
}

func TestParseLoginEvent(t *testing.T) {
	login := func(id, ip string) *Login {
		return parseEvent(`<Event><System><EventID>` + id + `</EventID><TimeCreated SystemTime='2026-12-31T06:03:41Z'/><EventRecordID>1</EventRecordID></System>` +
			`<EventData><Data Name='TargetUserName'>admin</Data><Data Name='IpAddress'>` + ip + `</Data></EventData></Event>`).Login
	}
	if l := login("4625", "::ffff:192.0.2.7"); l == nil || l.IP != "192.0.2.7" || l.OK || l.User != "admin" {
		t.Errorf("登录失败：%+v", l)
	}
	if l := login("4624", "192.0.2.7"); l == nil || !l.OK {
		t.Errorf("登录成功：%+v", l)
	}
	for _, ip := range []string{"-", "", "127.0.0.1", "::1"} {
		if l := login("4624", ip); l != nil {
			t.Errorf("%q 不是远程登录：%+v", ip, l)
		}
	}
}

func feed(p *auditParser, messages ...any) (records []Record) {
	for i := 0; i < len(messages); i += 2 {
		if r, ok := p.add(uint16(messages[i].(int)), messages[i+1].(string)); ok {
			records = append(records, r)
		}
	}
	return
}

const (
	syscallLine = `audit(1798696621.123:501): arch=c000003e syscall=59 success=yes exit=0 a0=55d a1=55e a2=55f a3=8 items=2 ppid=812 pid=4242 auid=4294967295 uid=33 gid=33 euid=33 comm="sh" exe="/usr/bin/dash" subj=unconfined key="page-of-swords"`
	execveLine  = `audit(1798696621.123:501): argc=3 a0="sh" a1="-c" a2=69643B20756E616D65202D61`
	endLine     = `audit(1798696621.123:501): `
)

func TestAuditExec(t *testing.T) {
	got := feed(&auditParser{}, 1300, syscallLine, 1309, execveLine, 1307, `audit(1798696621.123:501): cwd="/var/www"`, 1320, endLine)
	if len(got) != 1 || got[0].Start == nil {
		t.Fatalf("got %+v", got)
	}
	want := Start{Time: time.UnixMilli(1798696621123), PID: 4242, PPID: 812, Path: "/usr/bin/dash", Command: "sh -c id; uname -a"}
	if *got[0].Start != want {
		t.Errorf("got %+v, want %+v", *got[0].Start, want)
	}
}

func TestAuditInterleavedAndSplitArguments(t *testing.T) {
	other := strings.NewReplacer(":501", ":502", "pid=4242", "pid=4243")
	got := feed(&auditParser{},
		1300, syscallLine,
		1300, other.Replace(syscallLine),
		1309, `audit(1798696621.123:502): argc=2 a0="curl" a1_len=6 a1[0]="abc"`,
		1309, `audit(1798696621.123:502): a1[1]="def"`,
		1309, execveLine,
		1320, other.Replace(endLine),
		1320, endLine)
	if len(got) != 2 || got[0].Start.Command != "curl abcdef" || got[1].Start.Command != "sh -c id; uname -a" {
		t.Errorf("got %+v", got)
	}
}

func TestAuditIgnoresOthers(t *testing.T) {
	got := feed(&auditParser{},
		1300, strings.Replace(syscallLine, "page-of-swords", "other-rule", 1), 1309, execveLine, 1320, endLine,
		1300, strings.Replace(syscallLine, "success=yes", "success=no", 1), 1320, endLine,
		1300, "乱码", 1320, endLine)
	if len(got) != 0 {
		t.Errorf("不应产生记录：%+v", got)
	}
}

func TestAuditPendingIsBounded(t *testing.T) {
	p := &auditParser{}
	problems := 0
	for i := range 2 * maxPending {
		serial := string(rune('0'+i%10)) + strings.Repeat("1", i/10)
		if r, ok := p.add(auditExecve, `audit(1.0:`+serial+`): argc=1 a0="x"`); ok && r.Problem != "" {
			problems++
		}
	}
	if problems != 1 || len(p.pending) > maxPending {
		t.Errorf("提示 %d 次，仍有 %d 条未完成", problems, len(p.pending))
	}
}

func TestAuditLogin(t *testing.T) {
	got := feed(&auditParser{},
		1112, `audit(1798696621.123:9): pid=900 uid=0 auid=1000 ses=3 msg='op=login id=1000 exe="/usr/sbin/sshd" hostname=192.0.2.7 addr=192.0.2.7 terminal=ssh res=success'`,
		1112, `audit(1798696621.123:10): pid=901 uid=0 auid=4294967295 ses=4294967295 msg='op=login acct="root" exe="/usr/sbin/sshd" hostname=? addr=192.0.2.8 terminal=ssh res=failed'`,
		1112, `audit(1798696621.123:11): pid=902 uid=0 msg='op=login acct="root" exe="/usr/bin/login" hostname=? addr=? terminal=tty1 res=success'`)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
	if l := got[0].Login; l.User != "1000" || l.IP != "192.0.2.7" || !l.OK {
		t.Errorf("登录成功：%+v", l)
	}
	if l := got[1].Login; l.User != "root" || l.IP != "192.0.2.8" || l.OK {
		t.Errorf("登录失败：%+v", l)
	}
}
