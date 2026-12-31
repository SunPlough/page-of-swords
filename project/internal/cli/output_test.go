package cli

import "testing"

func TestSanitizeBlocksTerminalTricks(t *testing.T) {
	// 清屏指令、回车覆盖和文字方向反转，都可能让维护者看到假的内容。
	got := sanitize("正常\t内容\n\x1b[2Ja\rb\u202egpj.php")
	if want := "正常\t内容\n�[2Ja�b�gpj.php"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
