package api

import (
	"crypto/rand"
	"encoding/hex"
)

// NewUUID 生成 36 位 UUIDv4 字符串。IAM 是身份主数据的发号方之一，
// 不依赖业务模块，自带发号实现。
func NewUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("iam: crypto/rand unavailable: " + err.Error())
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
