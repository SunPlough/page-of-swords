package monitor

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

func TestParseStatWithTrickyName(t *testing.T) {
	boot := time.Unix(1_700_000_000, 0)
	// 进程名里带有括号、空格和换行，试图干扰解析。
	stat := "42 (a) R 1 (\nb) S 7 42 42 0 -1 4194560 1 2 3 4 150 50 0 0 20 0 1 0 12345 1000 200"
	got, err := parseStat(stat, boot)
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "a) R 1 (\nb" || got.PPID != 7 || got.cpuTime != 2*time.Second || !got.StartedAt.Equal(boot.Add(123*time.Second)) {
		t.Errorf("got %+v", got)
	}
	for _, bad := range []string{"", "42 (x", "42 (x) S 1"} {
		if _, err := parseStat(bad, boot); err == nil {
			t.Errorf("%q 应当报错", bad)
		}
	}
}

func TestParseTCP(t *testing.T) {
	data := `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 100 1 0 100 0 0 10 0
   1: 0100007F:0050 0200A8C0:C001 01 00000000:00000000 00:00000000 00000000     0        0 200 1 0 100 0 0 10 0
   2: 0100007F:0050 0200A8C0:C002 06 00000000:00000000 00:00000000 00000000     0        0 0 1 0 100 0 0 10 0
`
	got, err := parseTCP(data, map[string]int{"100": 11, "200": 22})
	if err != nil {
		t.Fatal(err)
	}
	want := []Connection{
		{State: StateListen, Local: netip.MustParseAddrPort("0.0.0.0:6379"), PID: 11},
		{State: StateEstablished, Local: netip.MustParseAddrPort("127.0.0.1:80"), Remote: netip.MustParseAddrPort("192.168.0.2:49153"), PID: 22},
	}
	if !slices.Equal(got, want) {
		t.Errorf("\n got %+v\nwant %+v", got, want)
	}
	for in, want := range map[string]string{
		"00000000000000000000000001000000:01BB": "[::1]:443",
		"0000000000000000FFFF00000100007F:0050": "[::ffff:127.0.0.1]:80",
	} {
		if got, err := parseAddr(in); err != nil || got.String() != want {
			t.Errorf("%s: got %v, %v", in, got, err)
		}
	}
}
