package pagination

// 计数信封（REST 标准 §六.3，Kotlin CountResult）：{"count": N}。
// count 型端点不套 PageResult；本包只造协议件，端点是否启用由消费方决定。

// CountResult 是计数端点的响应信封。
type CountResult struct {
	Count int64 `json:"count"`
}

// Count 构造计数信封（Kotlin Pages.count）。
func Count(n int64) CountResult { return CountResult{Count: n} }
