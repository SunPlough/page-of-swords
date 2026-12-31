package collect

import (
	"encoding/xml"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// 本文件解析 Windows 安全日志。解析与平台无关，因此在 Linux 上也能测试。

const (
	eventStart       = 4688
	eventLogin       = 4624
	eventLoginFailed = 4625
)

type winEvent struct {
	ID      int `xml:"System>EventID"`
	Created struct {
		Time time.Time `xml:"SystemTime,attr"`
	} `xml:"System>TimeCreated"`
	RecordID string `xml:"System>EventRecordID"`
	Data     []struct {
		Name  string `xml:"Name,attr"`
		Value string `xml:",chardata"`
	} `xml:"EventData>Data"`
}

// XML 不允许出现的控制字符。攻击者可以在命令行里放入它们，让记录无法解析。
var illegalXML = regexp.MustCompile(`[\x00-\x08\x0b\x0c\x0e-\x1f\x{FFFE}\x{FFFF}]|&#(x0*(1?[0-8bcefBCEF]|1[0-9a-fA-F]|[fF]{3}[eEfF])|0*([0-8]|1[124-9]|2[0-9]|3[01]));`)

// parseEvent 解析一条安全日志。与监控无关的记录只返回位置。
func parseEvent(text string) Record {
	var e winEvent
	if err := xml.Unmarshal([]byte(illegalXML.ReplaceAllString(text, "?")), &e); err != nil {
		return Record{Problem: fmt.Sprintf("有一条安全日志无法解析：%v", err)}
	}
	data := make(map[string]string, len(e.Data))
	for _, d := range e.Data {
		data[d.Name] = d.Value
	}
	r := Record{Cursor: e.RecordID}
	switch e.ID {
	case eventStart:
		r.Start = &Start{
			Time:    e.Created.Time,
			PID:     parseHex(data["NewProcessId"]),
			PPID:    parseHex(data["ProcessId"]),
			Path:    data["NewProcessName"],
			Parent:  data["ParentProcessName"],
			Command: strings.TrimSpace(data["CommandLine"]),
		}
	case eventLogin, eventLoginFailed:
		// 本机服务和计划任务也会产生登录记录，只有带远程地址的才是从外面登录。
		if ip, ok := remoteIP(data["IpAddress"]); ok {
			r.Login = &Login{Time: e.Created.Time, User: data["TargetUserName"], IP: ip, OK: e.ID == eventLogin}
		}
	}
	return r
}

func parseHex(s string) int {
	n, _ := strconv.ParseInt(s, 0, 64)
	return int(n)
}

func remoteIP(s string) (string, bool) {
	ip, err := netip.ParseAddr(s)
	if err != nil || ip.IsLoopback() || ip.IsUnspecified() {
		return "", false
	}
	return ip.Unmap().WithZone("").String(), true
}
