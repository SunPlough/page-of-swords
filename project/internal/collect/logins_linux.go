package collect

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/oscmd"
)

// Logins 读取 since 之后的 SSH 登录记录，逐条交给 found。
func Logins(ctx context.Context, since time.Time, found func(Login)) error {
	output, err := oscmd.Run(ctx, "", "journalctl", "--no-pager", "--quiet", "--output=short-unix",
		"--since=@"+strconv.FormatInt(since.Unix(), 10), "--identifier=sshd", "--identifier=sshd-session")
	if err != nil {
		return fmt.Errorf("读取登录记录失败：%w", err)
	}
	for line := range strings.Lines(output) {
		if login, ok := parseSSH(line); ok {
			found(login)
		}
	}
	return nil
}
