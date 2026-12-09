package query

// sort 参数解析（REST 标准 §四.6；Kotlin RsqlSorts/SortSpec）。
//
// sort 不是 RSQL 文法的一部分：RSQL（引擎在姊妹包 rsql）只定义 filter 的
// 约束语言（算子/字面量/AND/OR/分组）；sort 是并列的另一个查询参数，只与
// filter 共用「selector 白名单」这条纪律。语法是逗号分隔多字段 + `-` 前缀
// 降序（`sort=created_at,-name`），纯字符串切分 + 白名单校验，不经过 rsql
// 引擎——Kotlin 类名叫 RsqlSorts 只是查询协议家族的命名惯性，不代表它属于
// RSQL 文法。未知/空段 → 错误（400 语义）；空白 → nil（端点默认排序由
// 调用方补齐）。sortable 同时携带 selector→列映射（SQL 编译用；内存路径
// 只看键）。

import (
	"errors"
	"strings"
)

// SortSpec 是列表端点 sort 参数的编译产物（Kotlin SortSpec）：白名单内字段 + 方向。
// 服务层将其映射为 Comparator / ORDER BY；空列表 = 端点默认排序。
type SortSpec struct {
	Selector string
	Desc     bool
}

// ParseSorts 解析 sort 参数。错误文案与 Kotlin 正本逐字对齐：
// 空段 "sort field must not be blank"；未知字段 "Unknown sort field: X"。
func ParseSorts(sort string, sortable map[string]string) ([]SortSpec, error) {
	if strings.TrimSpace(sort) == "" {
		return nil, nil
	}
	specs := make([]SortSpec, 0, 4)
	for _, token := range strings.Split(sort, ",") {
		trimmed := strings.TrimSpace(token)
		if trimmed == "" {
			return nil, errors.New("sort field must not be blank")
		}
		desc := strings.HasPrefix(trimmed, "-")
		name := strings.TrimPrefix(trimmed, "-")
		if _, ok := sortable[name]; !ok {
			return nil, errors.New("Unknown sort field: " + name)
		}
		specs = append(specs, SortSpec{Selector: name, Desc: desc})
	}
	return specs, nil
}
