package tools

import (
	"context"

	"github.com/SunPlough/page-of-swords/project/internal/investigate"
)

func inspectFile(siteDirs []string) Tool {
	type args struct {
		Path string `json:"path"`
	}
	return Tool{
		Kind: KindCheck,
		Name: "inspect_file",
		Description: "在本机检查任意位置的一个文件，不返回文件内容。program 表示它是可执行程序，与扩展名无关。" +
			"origin 是来源：Windows 看数字签名，Linux 看是否由系统软件包安装。脚本和自行编译的程序通常没有可信来源。" +
			"signs 是网页后门的特征，为空不代表一定安全。created_at 是文件在磁盘上出现的时间，比修改时间更难伪造。" +
			"appeared_alone 表示它单独出现，而不是随网站部署或软件安装一起写入。",
		parameters: `{"type":"object","properties":{"path":{"type":"string","description":"文件的完整路径"}},"required":["path"]}`,
		run: withArgs(func(ctx context.Context, in args) (any, error) {
			return investigate.InspectFile(ctx, siteDirs, in.Path)
		}),
	}
}

// maxListed 比其他工具少，因为一次检查可能要看好几个目录。
const maxListed = 100

func listFiles() Tool {
	type args struct {
		Path string `json:"path"`
	}
	type result struct {
		page[investigate.Entry]
		Incomplete bool `json:"incomplete,omitempty"`
	}
	return Tool{
		Kind: KindCheck,
		Name: "list_files",
		Description: "列出本机任意一个目录中的文件和子目录，最近出现的排在前面，最多 100 项。只提供名称、大小和时间，不进入子目录。" +
			"用来查看可疑程序所在的目录。incomplete 表示目录中的内容太多，没有读完。",
		parameters: `{"type":"object","properties":{"path":{"type":"string","description":"目录的完整路径"}},"required":["path"]}`,
		run: withArgs(func(_ context.Context, in args) (any, error) {
			list, more, err := investigate.ListDir(in.Path)
			if err != nil {
				return nil, err
			}
			n := min(len(list), maxListed)
			shown := newPage(list[:n])
			shown.Omitted = len(list) - n
			return result{shown, more}, nil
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
