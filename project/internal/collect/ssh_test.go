package collect

import "testing"

func TestParseSSH(t *testing.T) {
	const prefix = "1767168000.123456 web sshd[1]: "
	for line, want := range map[string]Login{
		"Failed password for root from 203.0.113.9 port 22 ssh2":                                    {User: "root", IP: "203.0.113.9"},
		"Failed password for invalid user admin from 203.0.113.9 port 22 ssh2":                      {User: "admin", IP: "203.0.113.9"},
		"Accepted publickey for deploy from 198.51.100.7 port 22 ssh2: ED25519 SHA256:x":            {User: "deploy", IP: "198.51.100.7", OK: true},
		"Connection closed by authenticating user root 203.0.113.9 port 22 [preauth]":               {User: "root", IP: "203.0.113.9"},
		"Failed password for invalid user x from 8.8.8.8 port 1 ssh2 from 203.0.113.9 port 22 ssh2": {User: "x from 8.8.8.8 port 1 ssh2", IP: "203.0.113.9"},
		"Failed password for invalid user Accepted password for root from 203.0.113.9 port 22 ssh2": {User: "Accepted password for root", IP: "203.0.113.9"},
	} {
		got, ok := parseSSH(prefix + line)
		if !ok || got.User != want.User || got.IP != want.IP || got.OK != want.OK || got.Time.Unix() != 1767168000 {
			t.Errorf("%s\ngot %+v, %v", line, got, ok)
		}
	}
	for _, line := range []string{"", "x", prefix + "Server listening on 0.0.0.0 port 22.", prefix + "Failed password for root from UNKNOWN port 22"} {
		if got, ok := parseSSH(line); ok {
			t.Errorf("%q 不是登录记录：%+v", line, got)
		}
	}
}
