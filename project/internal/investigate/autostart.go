package investigate

import (
	"regexp"
	"strings"
	"time"
)

// 自启动项的种类。
const (
	StartSystemd = "systemd"
	StartCron    = "cron"
	StartTask    = "task"    // Windows 计划任务
	StartService = "service" // Windows 服务
	StartRun     = "run"     // Windows 注册表中的登录启动项
)

// Autostart 是一个开机或定时自动运行的项目。
type Autostart struct {
	// ID 由种类和位置组成，用来指明要停用哪一项。
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// Name 是服务名、任务路径、定时任务所在的文件，或注册表位置。
	Name    string `json:"name"`
	Command string `json:"command"`
	User    string `json:"user,omitempty"`
	// Entry 是种类特有的内容：定时任务的原文、服务的启动方式，或注册表中的值名。
	Entry      string    `json:"entry,omitempty"`
	ModifiedAt time.Time `json:"modified_at,omitzero"`
}

var commandSigns = []struct {
	name    string
	pattern *regexp.Regexp
}{
	{"下载后直接执行", regexp.MustCompile(`(?i)\b(curl|wget)\b[^;&]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b|\b(iex|invoke-expression)\b|downloadstring|mshta(\.exe)?["']?\s+https?:|certutil.*-urlcache`)},
	{"执行编码后的命令", regexp.MustCompile(`(?i)(powershell|pwsh)(\.exe)?["']?\s.*-e(nc|ncodedcommand|c)?\s+[a-z0-9+/=]{20,}|base64\s+(-d|--decode)[^;&]*\|\s*(ba|z|da)?sh\b`)},
	{"反弹命令行", regexp.MustCompile(`(?i)/dev/(tcp|udp)/|\b(nc|ncat|netcat)\b.*\s-e\s|\bbash\s+-i\b|socat\b.*\bexec:`)},
	{"从临时目录运行", tempPath},
}

var tempPath = regexp.MustCompile(`(?i)(^|[\s"'=;&|(])(/tmp/|/var/tmp/|/dev/shm/)|\\(windows\\temp|appdata\\local\\temp|users\\public)\\|%te?mp%`)

// RunsFromTemp 判断程序是否位于临时目录，或只存在于内存中。正常软件很少这样运行。
func RunsFromTemp(path string) bool {
	return tempPath.MatchString(path) || strings.HasPrefix(path, "/memfd:")
}

// shell 匹配用命令行解释器启动的命令。正常的 Windows 服务直接运行自己的程序，不会这样启动。
var shell = regexp.MustCompile(`(?i)^"?([^"]*\\)?(cmd|powershell|pwsh|mshta|wscript|cscript)(\.exe)?"?\s`)

// Signs 返回自启动项的可疑特征。
func (a Autostart) Signs() []string {
	found := CommandSigns(a.Command)
	if a.Kind == StartService && shell.MatchString(a.Command) {
		found = append(found, "Windows 服务通过命令行间接启动程序")
	}
	return found
}

// Runs 判断自启动项的命令中是否写有这个文件。
func (a Autostart) Runs(path string) bool {
	return regexp.MustCompile(`(?i)(^|[\s"'=;&|(])` + regexp.QuoteMeta(path) + `($|[\s"';&|)<>])`).MatchString(a.Command)
}

// CommandSigns 返回一条命令中的可疑特征。
func CommandSigns(command string) []string {
	var found []string
	for _, s := range commandSigns {
		if s.pattern.MatchString(command) {
			found = append(found, s.name)
		}
	}
	return found
}
