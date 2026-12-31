package investigate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/oscmd"
)

// S-1-5-32-544 是管理员组的固定编号，组名会随系统语言变化。
const accountScript = `$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
$admins = @([adsi]"WinNT://./$((New-Object Security.Principal.SecurityIdentifier 'S-1-5-32-544').Translate([Security.Principal.NTAccount]).Value.Split('\')[1]),group" |
  ForEach-Object { $_.Invoke('Members') } | ForEach-Object { $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) })
$users = Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True AND Disabled=False" | ForEach-Object {
  $profile = Get-CimInstance Win32_UserProfile -Filter "SID='$($_.SID)'"
  $logon = ''
  if ($profile.LastUseTime) { $logon = $profile.LastUseTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
  [pscustomobject]@{ name = $_.Name; admin = $admins -contains $_.Name; home = "$($profile.LocalPath)"; last = $logon }
}
ConvertTo-Json -Compress @($users)`

// Accounts 列出已启用的本地账号，以及它们的 SSH 公钥。
func Accounts(ctx context.Context) ([]Account, error) {
	output, err := oscmd.Run(ctx, "", "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", accountScript)
	if err != nil {
		return nil, fmt.Errorf("读取账号失败：%w", err)
	}
	var found []struct {
		Name  string
		Admin bool
		Home  string
		Last  string
	}
	if err := json.Unmarshal([]byte(output), &found); err != nil {
		return nil, fmt.Errorf("读取账号失败：%w", err)
	}
	// 管理员的公钥统一放在这个文件中，不使用个人目录里的。
	shared, err := readKeys(filepath.Join(os.Getenv("ProgramData"), "ssh", "administrators_authorized_keys"))
	if err != nil && !errors.Is(err, fs.ErrPermission) {
		return nil, fmt.Errorf("读取公钥失败：%w", err)
	}
	var list []Account
	for _, u := range found {
		a := Account{Name: u.Name, Admin: u.Admin}
		a.LastLogon, _ = time.Parse(time.RFC3339, u.Last) // 从未登录过的账号没有时间
		if u.Admin {
			a.Keys = shared
		} else if u.Home != "" {
			keys, err := readKeys(filepath.Join(u.Home, ".ssh", "authorized_keys"))
			if err != nil && !errors.Is(err, fs.ErrPermission) {
				return nil, fmt.Errorf("读取公钥失败：%w", err)
			}
			a.Keys = keys
		}
		list = append(list, a)
	}
	return list, nil
}
