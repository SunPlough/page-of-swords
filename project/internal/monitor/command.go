package monitor

import (
	"net/netip"
	"strings"
	"unicode"
)

const maxShown = 2000

// printable 去掉控制字符并限制长度。内容可能由攻击者构造，直接显示会干扰终端。
func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > maxShown {
		return string(r[:maxShown]) + "…（已截断）"
	}
	return s
}

// commandPattern 把命令行中每次都不同的路径和数字换成 *，使同一种用法只需确认一次。
// 决定“运行什么、连接哪里”的部分保持原样，确认一条命令不会连带放过其他脚本或地址。
func commandPattern(command string) string {
	words := strings.Fields(command)
	for i := 1; i < len(words); i++ {
		previous := strings.ToLower(words[i-1])
		runs := previous == "-c" || previous == "/c" || i == 1 && isTool(programName(strings.Trim(words[0], `"'`)))
		if !runs {
			words[i] = wordPattern(words[i])
		}
	}
	return strings.Join(words, " ")
}

func wordPattern(word string) string {
	if strings.ContainsAny(word, ";|&$`<>(){}!#%^") { // 可能拼接了别的命令
		return word
	}
	if scheme, rest, ok := strings.Cut(word, "://"); ok {
		host, _, _ := strings.Cut(rest, "/")
		return scheme + "://" + host + "/*"
	}
	host, _, _ := strings.Cut(word, "/") // 地址也可能不带协议，例如 example.com/a、192.0.2.1:80
	if _, err := netip.ParseAddr(host); err == nil {
		return word
	}
	if _, err := netip.ParseAddrPort(host); err == nil {
		return word
	}
	if host != word && strings.Contains(strings.Trim(host, "."), ".") {
		return word
	}
	if strings.ContainsAny(word, `/\0123456789`) {
		return "*"
	}
	return word
}
