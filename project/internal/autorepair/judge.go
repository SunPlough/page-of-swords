package autorepair

import (
	"context"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/investigate"
	"github.com/SunPlough/page-of-swords/project/internal/monitor"
)

const (
	newFile       = 7 * 24 * time.Hour // 这段时间内出现的文件算新文件
	attackWindow  = 24 * time.Hour     // 只看这段时间内的登录和访问
	failedLogins  = 10
	attackRequest = 5
)

// keyFiles 是网站的入口和配置文件，移走后网站很可能无法打开。被篡改时应从备份恢复。
var keyFiles = []string{
	"index", "default", "main", "app", "config", "configuration", "settings", "wp-config", "wp-load", "wp-settings", "functions",
	"web", "global", ".htaccess", ".user",
}

func (r *Repairer) judgeFile(ctx context.Context, path string) (verdict, error) {
	f, err := investigate.InspectFile(ctx, r.SiteDirs, path)
	if err != nil {
		return verdict{}, err
	}
	if !f.InSite {
		return r.judgeHostFile(ctx, f)
	}
	name := strings.ToLower(filepath.Base(path))
	if name == ".htaccess" || slices.Contains(keyFiles, strings.TrimSuffix(name, filepath.Ext(name))) {
		return unsure("可能是网站的入口或配置文件，移走后网站可能无法打开"), nil
	}
	return judgeScript(f, r.Releasing)
}

func judgeScript(s investigate.File, isReleasing func() (bool, error)) (verdict, error) {
	if len(s.Signs) == 0 {
		return unsure("没有找到网页后门的特征"), nil
	}
	found := strings.Join(s.Signs, "、")
	if s.InUpload {
		return confirmed("位于上传目录，含有网页后门特征：%s", found), nil
	}
	if s.CreatedAt.IsZero() || time.Since(s.CreatedAt) > newFile {
		return unsure("含有可疑特征（%s），但不是最近出现的文件，可能是网站原有的程序", found), nil
	}
	if !s.Alone {
		return unsure("含有可疑特征（%s），但和其他文件一起出现，可能是网站部署或更新", found), nil
	}
	releasing, err := isReleasing()
	if err != nil {
		return verdict{}, err
	}
	if releasing {
		return unsure("含有可疑特征（%s），但网站正在发布", found), nil
	}
	return confirmed("最近 7 天单独出现的文件，含有网页后门特征：%s", found), nil
}

func (r *Repairer) judgeAddress(ctx context.Context, ip string) (verdict, error) {
	since := time.Now().Add(-attackWindow)
	logins, loginErr := investigate.Logins(ctx, since)
	for _, l := range logins {
		if l.IP != ip {
			continue
		}
		if l.Succeeded > 0 {
			return unsure("这个 IP 成功登录过，可能是维护者，也可能已被攻破"), nil
		}
		if l.Failed >= failedLogins {
			return confirmed("24 小时内登录失败 %d 次，没有成功过", l.Failed), nil
		}
	}
	report, accessErr := investigate.AccessLog(ctx, r.AccessLogs, investigate.AccessQuery{Since: since, IP: ip})
	if loginErr != nil && accessErr != nil {
		return unsure("登录记录和访问日志都无法读取"), nil
	}
	for _, v := range report.Visitors {
		if v.IP == ip && report.Untimed > 0 {
			return unsure("有 %d 次可疑请求，但访问日志没有记录时间，无法确认是最近发生的", v.Suspicious), nil
		}
		if v.IP == ip {
			return judgeVisitor(v), nil
		}
	}
	return unsure("登录记录和访问日志中没有找到足够的攻击证据"), nil
}

func judgeVisitor(v investigate.Visitor) verdict {
	switch {
	case v.Suspicious < attackRequest:
		return unsure("24 小时内只有 %d 次可疑请求，证据不足", v.Suspicious)
	case v.Normal > v.Suspicious: // 封禁 CDN 节点会让大量访客打不开网站
		return unsure("有 %d 次可疑请求，但正常请求更多（%d 次），可能是 CDN 或多人共用的 IP", v.Suspicious, v.Normal)
	}
	return confirmed("24 小时内有 %d 次可疑请求", v.Suspicious)
}

// privatePorts 是不应对公网开放的服务。
var privatePorts = map[uint16]string{
	135: "Windows RPC", 139: "文件共享", 445: "文件共享", 873: "rsync", 1433: "SQL Server", 1521: "Oracle",
	2375: "Docker", 2379: "etcd", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch",
	11211: "Memcached", 27017: "MongoDB",
}

func judgePort(port uint16) (verdict, error) {
	service, ok := privatePorts[port]
	if !ok {
		return unsure("不在常见的高风险端口中，可能是网站需要的服务"), nil
	}
	connections, err := monitor.Connections()
	if err != nil {
		return verdict{}, err
	}
	for _, c := range connections {
		remote := c.Remote.Addr()
		if c.Local.Port() == port && c.State != monitor.StateListen && remote.IsGlobalUnicast() && !remote.IsPrivate() {
			return unsure("%s 正在被公网地址使用，可能是你自己的远程连接", service), nil
		}
	}
	return confirmed("%s 不应对公网开放", service), nil
}

func judgeAutostart(a investigate.Autostart) verdict {
	if signs := a.Signs(); len(signs) > 0 {
		return confirmed("含有可疑特征：%s", strings.Join(signs, "、"))
	}
	return unsure("没有找到可疑特征")
}

func judgeProcess(path string) verdict {
	if investigate.RunsFromTemp(path) {
		return confirmed("程序位于临时目录，或只存在于内存中")
	}
	return unsure("程序不在临时目录中")
}
