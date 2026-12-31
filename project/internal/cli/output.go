package cli

import (
	"io"
	"os"
	"strings"
	"unicode"
)

// stdout 用于显示来自服务器和模型的内容。文件名等可能由攻击者构造，
// 其中的控制字符能改写终端画面，误导维护者确认处置，所以统一替换掉。
var stdout io.Writer = safeWriter{os.Stdout}

type safeWriter struct {
	w io.Writer
}

func (s safeWriter) Write(p []byte) (int, error) {
	if _, err := io.WriteString(s.w, sanitize(string(p))); err != nil {
		return 0, err
	}
	return len(p), nil
}

func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' || !unicode.In(r, unicode.Cc, unicode.Cf) {
			return r
		}
		return unicode.ReplacementChar
	}, s)
}
