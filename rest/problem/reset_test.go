package problem

// 注册表复位（仅测试构建可见）：RegisterProblem/RegisterProblemText 写的是
// 包级全局（problemStatuses/problemTitles/problemDetails），跨用例泄漏会让
// 用例间产生顺序耦合——注册类用例 defer 复位，恢复出厂目录与空状态映射，
// IsSystemCode 判定不受影响（systemCodes 是 init 期快照，不随复位变）。

func resetProblemRegistry() {
	problemStatuses.Range(func(k, v any) bool {
		problemStatuses.Delete(k)
		return true
	})
	problemTitles = defaultProblemTitles()
	problemDetails = defaultProblemDetails()
}
