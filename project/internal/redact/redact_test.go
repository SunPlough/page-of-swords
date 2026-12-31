package redact

import "testing"

func TestURL(t *testing.T) {
	for raw, want := range map[string]string{
		"/a.php?id=1%20union%20select%201&page=2": "/a.php?id=1%20union%20select%201&page=2", // 攻击证据要保留
		"/login?user=bob&password=abc&x=1":        "/login?user=***&password=***&x=1",
		"/cb?access%5Ftoken=abc":                  "/cb?access%5Ftoken=***",
		"/reset?token=":                           "/reset?token=",
		"/plain":                                  "/plain",
	} {
		if got := URL(raw); got != want {
			t.Errorf("%s: got %s, want %s", raw, got, want)
		}
	}
}
