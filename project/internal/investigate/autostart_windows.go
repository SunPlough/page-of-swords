package investigate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"golang.org/x/sys/windows/registry"

	"github.com/SunPlough/page-of-swords/project/internal/oscmd"
)

// 只读取信息。先设置输出编码，否则中文会变成乱码。
const autostartScript = `$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
$tasks = Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' } | ForEach-Object {
  $actions = $_.Actions | Where-Object { $_.Execute } | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }
  [pscustomobject]@{ name = $_.TaskPath + $_.TaskName; user = "$($_.Principal.UserId)"; command = "$($actions -join ' && ')" }
}
$services = Get-CimInstance Win32_Service | Where-Object { $_.StartMode -ne 'Disabled' } | ForEach-Object {
  [pscustomobject]@{ name = $_.Name; user = "$($_.StartName)"; command = "$($_.PathName)"; mode = $_.StartMode }
}
ConvertTo-Json -Compress -Depth 3 @{ tasks = @($tasks); services = @($services) }`

// Autostarts 列出已启用的计划任务、服务和注册表启动项。系统自带的不列出，omitted 是它们的数量。
func Autostarts(ctx context.Context) (list []Autostart, omitted int, err error) {
	output, err := oscmd.Run(ctx, "", "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", autostartScript)
	if err != nil {
		return nil, 0, fmt.Errorf("读取自启动项失败：%w", err)
	}
	type entry struct{ Name, User, Command, Mode string }
	var found struct{ Tasks, Services []entry }
	if err := json.Unmarshal([]byte(output), &found); err != nil {
		return nil, 0, fmt.Errorf("读取自启动项失败：%w", err)
	}
	add := func(kind string, e entry) {
		if builtIn(e.Command) {
			omitted++
			return
		}
		list = append(list, Autostart{ID: kind + ":" + e.Name, Kind: kind, Name: e.Name, User: e.User, Command: e.Command, Entry: e.Mode})
	}
	for _, e := range found.Tasks {
		add(StartTask, e)
	}
	for _, e := range found.Services {
		add(StartService, e)
	}
	run, err := runKeys()
	return append(list, run...), omitted, err
}

// 系统目录中的程序不列出，但能执行任意内容的除外。
var hosts = []string{"cmd", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32", "msbuild", "certutil", "bitsadmin"}

func builtIn(command string) bool {
	program := strings.ToLower(os.ExpandEnv(windowsEnv(program(command))))
	if program == "" { // 没有命令的任务由系统组件处理
		return true
	}
	root := strings.ToLower(os.Getenv("SystemRoot")) + `\`
	if strings.HasPrefix(program, `\systemroot\`) || !strings.Contains(program, `\`) {
		program = root + strings.TrimPrefix(program, `\systemroot\`)
	}
	if !strings.HasPrefix(program, root) || strings.HasPrefix(program, root+`temp\`) {
		return false
	}
	name := strings.TrimSuffix(program[strings.LastIndex(program, `\`)+1:], ".exe")
	for _, host := range hosts {
		if name == host {
			return false
		}
	}
	return true
}

// program 从命令中取出程序路径。
func program(command string) string {
	command = strings.TrimPrefix(strings.TrimSpace(command), `\??\`)
	if rest, ok := strings.CutPrefix(command, `"`); ok {
		path, _, _ := strings.Cut(rest, `"`)
		return path
	}
	if i := strings.Index(strings.ToLower(command), ".exe"); i >= 0 {
		return command[:i+len(".exe")]
	}
	path, _, _ := strings.Cut(command, " ")
	return path
}

// windowsEnv 把 %name% 换成 Go 能识别的 ${name}。
func windowsEnv(s string) string {
	parts := strings.Split(s, "%")
	for i := 1; i < len(parts)-1; i += 2 {
		parts[i] = "${" + parts[i] + "}"
	}
	return strings.Join(parts, "")
}

const runKey = `Software\Microsoft\Windows\CurrentVersion\Run`

// runKeys 列出所有用户的登录启动项。没有登录的用户，其注册表不会加载，因此看不到。
func runKeys() ([]Autostart, error) {
	locations := []string{`HKLM\` + runKey, `HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`}
	users, err := registry.USERS.ReadSubKeyNames(0)
	if err != nil {
		return nil, fmt.Errorf("读取注册表启动项失败：%w", err)
	}
	for _, sid := range users {
		if !strings.HasSuffix(sid, "_Classes") {
			locations = append(locations, `HKU\`+sid+`\`+runKey)
		}
	}
	var list []Autostart
	for _, location := range locations {
		key, err := OpenRunKey(location, registry.QUERY_VALUE)
		if errors.Is(err, registry.ErrNotExist) || errors.Is(err, os.ErrPermission) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("读取注册表启动项失败：%w", err)
		}
		names, err := key.ReadValueNames(0)
		for _, name := range names {
			if command, _, valueErr := key.GetStringValue(name); valueErr == nil {
				list = append(list, Autostart{
					ID: StartRun + ":" + location + `\` + name, Kind: StartRun, Name: location, Command: command, Entry: name,
				})
			}
		}
		key.Close()
		if err != nil {
			return nil, fmt.Errorf("读取注册表启动项失败：%w", err)
		}
	}
	return list, nil
}

// OpenRunKey 打开以 HKLM 或 HKU 开头的注册表位置。
func OpenRunKey(location string, access uint32) (registry.Key, error) {
	root, path, _ := strings.Cut(location, `\`)
	if root == "HKLM" {
		return registry.OpenKey(registry.LOCAL_MACHINE, path, access)
	}
	return registry.OpenKey(registry.USERS, path, access)
}
