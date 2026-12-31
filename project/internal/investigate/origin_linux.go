package investigate

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/SunPlough/page-of-swords/project/internal/oscmd"
)

const dpkgLists = "/var/lib/dpkg/info"

// FileOrigin 判断文件是否由系统软件包安装。没有核对内容，被替换过的系统文件仍会显示为可信。
func FileOrigin(ctx context.Context, path string, _ *os.File) Origin {
	owned, err := packaged(ctx, path)
	switch {
	case err != nil:
		return Origin{OriginUnknown, "读不到软件包记录"}
	case owned:
		return Origin{OriginTrusted, "由系统软件包安装，没有核对内容是否被改过"}
	}
	return Origin{OriginNone, "不属于任何系统软件包"}
}

func packaged(ctx context.Context, path string) (bool, error) {
	if lists, _ := filepath.Glob(dpkgLists + "/*.list"); len(lists) > 0 {
		return listed(lists, path)
	}
	// 列出全部文件再比对，不把路径交给命令。
	output, err := oscmd.Run(ctx, "", "rpm", "-qa", "--list")
	return strings.Contains("\n"+output, "\n"+path+"\n"), err
}

// listed 在 dpkg 的文件清单中查找。新系统把 /bin 等目录并入了 /usr，清单中可能还是原来的写法。
func listed(lists []string, path string) (bool, error) {
	old := strings.TrimPrefix(path, "/usr")
	for _, list := range lists {
		f, err := os.Open(list)
		if err != nil {
			return false, err
		}
		found, scanner := false, bufio.NewScanner(f)
		for !found && scanner.Scan() {
			found = scanner.Text() == path || scanner.Text() == old
		}
		f.Close()
		if err := scanner.Err(); found || err != nil {
			return found, err
		}
	}
	return false, nil
}
