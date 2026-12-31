package monitor

import (
	"path/filepath"
	"slices"
	"strings"
)

// 名称去掉了 .exe 和末尾的版本号，例如 php-fpm8.2 写作 php-fpm。
// 挑选时参考了 SigmaHQ 的 Suspicious Web Server Child Process 规则
// （作者 Florian Roth、Nasreddine Bencherchali 等，DRL 1.1，https://github.com/SigmaHQ/sigma）。
var (
	// 命令行方式的 php 和 java 也常用于与网站无关的任务，需要时由维护者在配置中添加。
	webPrograms = []string{"nginx", "httpd", "apache", "caddy", "lighttpd", "php-fpm", "php-cgi", "lsphp", "litespeed",
		"openlitespeed", "frankenphp", "w3wp", "iisexpress", "tomcat", "uwsgi", "gunicorn", "unicorn", "node", "nodejs"}

	// 网站程序通常不会启动这些命令行、下载工具、脚本解释器和系统管理工具。
	toolPrograms = []string{
		"sh", "bash", "dash", "ash", "zsh", "ksh", "csh", "tcsh", "fish", "busybox",
		"cmd", "powershell", "pwsh", "wscript", "cscript", "mshta",
		"curl", "wget", "nc", "nc.openbsd", "nc.traditional", "ncat", "netcat", "socat", "telnet", "ftp", "tftp", "ssh", "scp",
		"certutil", "bitsadmin",
		"python", "perl", "ruby", "lua", "php",
		"sudo", "su", "crontab", "at", "schtasks", "sc", "reg", "net", "wmic", "rundll", "regsvr",
		"whoami", "id", "uname", "hostname", "ipconfig", "ifconfig", "ip", "netstat", "systeminfo", "tasklist",
	}
)

// programName 返回便于比较的程序名。
func programName(path string) string {
	name := strings.ToLower(filepath.Base(strings.TrimSuffix(path, " (deleted)")))
	name = strings.TrimSuffix(name, ".exe")
	if short := strings.TrimRight(name, "0123456789.-"); short != "" {
		return short
	}
	return name
}

func isTool(name string) bool { return slices.Contains(toolPrograms, name) }

// isConsoleHost 判断是否为 Windows 给每个命令行程序配套启动的窗口程序。
func isConsoleHost(path string) bool {
	return strings.HasSuffix(strings.ToLower(path), `:\windows\system32\conhost.exe`)
}
