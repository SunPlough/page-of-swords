package investigate

// 文件来源的结论。
const (
	OriginTrusted = "可信"
	OriginNone    = "没有可信来源"
	OriginUnknown = "无法确认"
)

// Origin 说明文件来自哪里。Windows 看数字签名，Linux 看是否由系统软件包安装。
type Origin struct {
	Status string `json:"status"`
	Detail string `json:"detail"`
}
