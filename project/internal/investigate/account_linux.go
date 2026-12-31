package investigate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

var adminGroups = []string{"sudo", "wheel", "admin"}

// Accounts 列出可以登录的账号，以及它们的 SSH 公钥。
func Accounts(context.Context) ([]Account, error) {
	users, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return nil, fmt.Errorf("读取账号失败：%w", err)
	}
	groups, err := os.ReadFile("/etc/group")
	if err != nil {
		return nil, fmt.Errorf("读取账号失败：%w", err)
	}
	list, homes := parseAccounts(string(users), string(groups))
	for i, home := range homes {
		for _, name := range []string{"authorized_keys", "authorized_keys2"} {
			keys, keyErr := readKeys(filepath.Join(home, ".ssh", name))
			err = errors.Join(err, keyErr)
			list[i].Keys = append(list[i].Keys, keys...)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("读取公钥失败：%w", err)
	}
	return list, nil
}

// parseAccounts 只返回能够登录的账号，homes 是对应的个人目录。
func parseAccounts(passwd, group string) (list []Account, homes []string) {
	admins, adminIDs := []string{}, []string{"0"}
	for line := range strings.Lines(group) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) == 4 && slices.Contains(adminGroups, f[0]) {
			admins = append(admins, strings.Split(f[3], ",")...)
			adminIDs = append(adminIDs, f[2])
		}
	}
	for line := range strings.Lines(passwd) {
		f := strings.Split(strings.TrimSpace(line), ":")
		if len(f) != 7 || strings.HasSuffix(f[6], "nologin") || strings.HasSuffix(f[6], "false") || strings.HasSuffix(f[6], "sync") ||
			strings.HasSuffix(f[6], "shutdown") || strings.HasSuffix(f[6], "halt") {
			continue
		}
		// UID 为 0 的账号都是管理员，不论名字是什么。
		admin := f[2] == "0" || slices.Contains(admins, f[0]) || slices.Contains(adminIDs, f[3])
		list = append(list, Account{Name: f[0], Admin: admin})
		homes = append(homes, f[5])
	}
	return list, homes
}
