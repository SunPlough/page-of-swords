package tools

import (
	"context"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/investigate"
	"github.com/SunPlough/page-of-swords/project/internal/redact"
)

func inspectScript(siteDirs []string) Tool {
	type args struct {
		Path string `json:"path"`
	}
	return Tool{
		Kind: KindCheck,
		Name: "inspect_script",
		Description: "在本机检查网站目录中的一个文件是否带有网页后门的特征，不返回文件内容。" +
			"signs 是找到的特征，为空不代表一定安全。created_at 是文件在磁盘上出现的时间，比修改时间更难伪造。" +
			"appeared_alone 表示它单独出现，而不是随网站部署或更新一起写入。",
		parameters: `{"type":"object","properties":{"path":{"type":"string","description":"文件的完整路径"}},"required":["path"]}`,
		run: withArgs(func(_ context.Context, in args) (any, error) {
			return investigate.InspectScript(siteDirs, in.Path)
		}),
	}
}

func listSensitiveFiles(siteDirs []string) Tool {
	return Tool{
		Kind: KindCheck,
		Name: "list_sensitive_files",
		Description: "列出网站目录中不应公开的文件，例如 .env、数据库备份、.git 目录和私钥。" +
			"只看文件名，不确定访客能否真的下载到。最多返回 100 个。",
		parameters: noParameters,
		run: withArgs(func(ctx context.Context, _ struct{}) (any, error) {
			if len(siteDirs) == 0 {
				return nil, errNoSite
			}
			files, err := investigate.SensitiveFiles(ctx, siteDirs, 100)
			if err != nil {
				return nil, err
			}
			return newPage(files), nil
		}),
	}
}

func queryAccessLog(locations []string) Tool {
	type args struct {
		Hours int    `json:"hours"`
		IP    string `json:"ip"`
		Path  string `json:"path"`
	}
	return Tool{
		Kind: KindCheck,
		Name: "query_access_log",
		Description: "查询网站访问日志。visitors 按来源 IP 汇总，可疑的排在前面。requests 是最近的请求，" +
			"没有指定 ip 和 path 时只包含可疑的请求。网址由访客填写，其中的敏感参数已经隐藏。" +
			"untimed 是没有记录时间的请求数，它们可能早于查询的时间范围。" +
			"发现可疑脚本后，可以用 path 查谁访问过它。",
		parameters: `{"type":"object","properties":{` + hoursParameter + `,` +
			`"ip":{"type":"string","description":"只看这个来源 IP，可以不填"},` +
			`"path":{"type":"string","description":"只看网址中包含这段文字的请求，例如 /uploads/a.php，可以不填"}},"required":["hours"]}`,
		run: withArgs(func(ctx context.Context, in args) (any, error) {
			since, err := hoursAgo(in.Hours)
			if err != nil {
				return nil, err
			}
			return investigate.AccessLog(ctx, locations, investigate.AccessQuery{Since: since, IP: in.IP, Path: in.Path})
		}),
	}
}

func listLogins() Tool {
	type args struct {
		Hours int `json:"hours"`
	}
	return Tool{
		Kind: KindCheck,
		Name: "list_logins",
		Description: "按来源 IP 汇总 SSH 或远程桌面登录，成功过的排在前面。failed 是失败次数，users 是登录成功的用户。" +
			"重点看先失败多次、后来成功的来源。",
		parameters: `{"type":"object","properties":{` + hoursParameter + `},"required":["hours"]}`,
		run: withArgs(func(ctx context.Context, in args) (any, error) {
			since, err := hoursAgo(in.Hours)
			if err != nil {
				return nil, err
			}
			list, err := investigate.Logins(ctx, since)
			if err != nil {
				return nil, err
			}
			return newPage(list), nil
		}),
	}
}

// autostartView 不含定时任务的原文，因为里面的命令没有脱敏。
type autostartView struct {
	ID         string    `json:"id"`
	Kind       string    `json:"kind"`
	Name       string    `json:"name"`
	User       string    `json:"user,omitempty"`
	Command    string    `json:"command"`
	ModifiedAt time.Time `json:"modified_at,omitzero"`
	Signs      []string  `json:"signs,omitempty"`
}

func listAutostart() Tool {
	return Tool{
		Kind: KindCheck,
		Name: "list_autostart",
		Description: "列出开机启动项和定时任务，包括 systemd、cron、Windows 计划任务、服务和注册表启动项。" +
			"系统自带的不列出，omitted 是它们的数量。signs 是命令中的可疑特征，命令中的密码已经隐藏。",
		parameters: noParameters,
		run: withArgs(func(ctx context.Context, _ struct{}) (any, error) {
			list, omitted, err := investigate.Autostarts(ctx)
			if err != nil {
				return nil, err
			}
			views := make([]autostartView, 0, len(list))
			for _, a := range list {
				views = append(views, autostartView{
					a.ID, a.Kind, a.Name, a.User, redact.Command(a.Command), a.ModifiedAt, a.Signs(),
				})
			}
			result := newPage(views)
			result.Omitted += omitted
			return result, nil
		}),
	}
}

func listAccounts() Tool {
	return Tool{
		Kind: KindCheck,
		Name: "list_accounts",
		Description: "列出可以登录的账号、是否是管理员，以及允许登录的 SSH 公钥指纹。" +
			"留意陌生的管理员，以及最近改动过的公钥文件。",
		parameters: noParameters,
		run: withArgs(func(ctx context.Context, _ struct{}) (any, error) {
			list, err := investigate.Accounts(ctx)
			if err != nil {
				return nil, err
			}
			for _, a := range list {
				for i := range a.Keys {
					a.Keys[i].Comment = "" // 备注通常是邮箱或电脑名，用指纹就能对照
				}
			}
			return newPage(list), nil
		}),
	}
}
