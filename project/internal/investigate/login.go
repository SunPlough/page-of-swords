package investigate

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/SunPlough/page-of-swords/project/internal/collect"
)

// Login 汇总一个来源 IP 的登录情况。
type Login struct {
	IP        string `json:"ip"`
	Failed    int    `json:"failed"`
	Succeeded int    `json:"succeeded"`
	// Users 是登录成功的用户。失败时的用户名可能是误填的密码，不记录。
	Users []string  `json:"users,omitempty"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
}

// Logins 按来源 IP 汇总 since 之后的远程登录，成功过的排在前面，其次按失败次数排列。
func Logins(ctx context.Context, since time.Time) ([]Login, error) {
	byIP := map[string]*Login{}
	err := collect.Logins(ctx, since, func(l collect.Login) {
		s := byIP[l.IP]
		if s == nil {
			s = &Login{IP: l.IP, First: l.Time}
			byIP[l.IP] = s
		}
		s.Last = l.Time
		if !l.OK {
			s.Failed++
			return
		}
		s.Succeeded++
		if !slices.Contains(s.Users, l.User) {
			s.Users = append(s.Users, l.User)
		}
	})
	if err != nil {
		return nil, err
	}
	list := make([]Login, 0, len(byIP))
	for _, l := range byIP {
		list = append(list, *l)
	}
	slices.SortFunc(list, func(a, b Login) int {
		return cmp.Or(cmp.Compare(min(b.Succeeded, 1), min(a.Succeeded, 1)), cmp.Compare(b.Failed, a.Failed), cmp.Compare(a.IP, b.IP))
	})
	return list, nil
}
