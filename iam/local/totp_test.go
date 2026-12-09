package local_test

// local TOTP（RFC 6238）纯实现测试：参数集（SHA1/6 位/30s）、±1 步容差、
// 恒时比对与 Base32 密钥形状逐字对齐 Kotlin IamTotpService（语义权威）。
// RFC 6238 附录 B 的 SHA1 官方向量按 6 位截断锁定计算正确性。

import (
	"testing"
	"time"

	localiam "code.zhenbei.tech/unilibs/iam/local"
)

// RFC 6238 附录 SHA1 向量的种子密钥（ASCII "12345678901234567890" 的 Base32）。
const rfcSecret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"

func at(second int64) time.Time { return time.Unix(second, 0).UTC() }

// TestTOTPRFC6238Vectors：官方向量（8 位 HOTP 截 6 位）逐条锁死。
func TestTOTPRFC6238Vectors(t *testing.T) {
	var totp localiam.TotpService
	vectors := []struct {
		t    int64
		code string
	}{
		{59, "287082"},
		{1111111109, "081804"},
		{1111111111, "050471"},
		{1234567890, "005924"},
		{2000000000, "279037"},
		{20000000000, "353130"},
	}
	for _, v := range vectors {
		now := at(v.t)
		if got := totp.CurrentCode(rfcSecret, now); got != v.code {
			t.Fatalf("CurrentCode(T=%d) = %q, want %q", v.t, got, v.code)
		}
		if !totp.Verify(rfcSecret, v.code, now) {
			t.Fatalf("Verify(T=%d, %q) = false, want true", v.t, v.code)
		}
	}
}

// TestTOTPVerifySkewTolerance：±1 步（±30s）时钟漂移容忍，±2 步拒绝。
func TestTOTPVerifySkewTolerance(t *testing.T) {
	var totp localiam.TotpService
	code := totp.CurrentCode(rfcSecret, at(1_000_000))
	for _, skew := range []int64{-30, 0, 30} {
		if !totp.Verify(rfcSecret, code, at(1_000_000+skew)) {
			t.Fatalf("Verify(skew=%ds) = false, want true（±1 步容差）", skew)
		}
	}
	for _, skew := range []int64{-60, 60} {
		if totp.Verify(rfcSecret, code, at(1_000_000+skew)) {
			t.Fatalf("Verify(skew=%ds) = true, want false（±2 步拒绝）", skew)
		}
	}
}

// TestTOTPVerifyMalformed：secret/code 任一为空或格式不符 → false（不 panic）。
func TestTOTPVerifyMalformed(t *testing.T) {
	var totp localiam.TotpService
	now := at(59)
	cases := []struct{ secret, code string }{
		{"", "287082"},            // 空 secret
		{"   ", "287082"},         // 空白 secret
		{rfcSecret, ""},           // 空 code
		{rfcSecret, "28708"},      // 5 位
		{rfcSecret, "2870823"},    // 7 位
		{rfcSecret, "28708a"},     // 非数字
		{rfcSecret, "abcdef"},     // 全字母
		{"NOT@BASE32!", "287082"}, // 非法 Base32 字符
	}
	for _, c := range cases {
		if totp.Verify(c.secret, c.code, now) {
			t.Fatalf("Verify(secret=%q, code=%q) = true, want false", c.secret, c.code)
		}
	}
}

// TestTOTPVerifyCaseInsensitiveSecret：Kotlin base32Decode 预清洗（大写化、
// 去空白/填充符）的同款容错——小写 secret 与带填充符等价。
func TestTOTPVerifyCaseInsensitiveSecret(t *testing.T) {
	var totp localiam.TotpService
	now := at(59)
	lower := "gezdgnbvgy3tqojqgezdgnbvgy3tqojq"
	if !totp.Verify(lower, "287082", now) {
		t.Fatal("Verify(lowercase secret) = false, want true（解码容错）")
	}
}

// TestTOTPGenerateSecretShape：20 随机字节 → Base32 无填充 32 字符；两次生成
// 不同（随机性）。
func TestTOTPGenerateSecretShape(t *testing.T) {
	var totp localiam.TotpService
	seen := map[string]bool{}
	for i := 0; i < 8; i++ {
		secret := totp.GenerateSecret()
		if len(secret) != 32 {
			t.Fatalf("secret len = %d, want 32（20 字节 Base32 无填充）", len(secret))
		}
		for _, c := range secret {
			if !(c >= 'A' && c <= 'Z' || c >= '2' && c <= '7') {
				t.Fatalf("secret %q 含非 Base32 字符 %q", secret, c)
			}
		}
		if seen[secret] {
			t.Fatalf("secret %q 重复出现（随机性缺失）", secret)
		}
		seen[secret] = true
		// 生成的密钥必须可自证：当前码能被 Verify 接受。
		now := time.Now()
		if !totp.Verify(secret, totp.CurrentCode(secret, now), now) {
			t.Fatalf("generated secret %q 无法自证", secret)
		}
	}
}

// TestTOTPOtpauthURL：标准迁移 URL 形状（认证器扫码导入）。
func TestTOTPOtpauthURL(t *testing.T) {
	var totp localiam.TotpService
	url := totp.OtpauthURL(rfcSecret, "alice@example.com", "Example")
	want := "otpauth://totp/Example%3Aalice%40example.com" +
		"?secret=" + rfcSecret + "&issuer=Example&algorithm=SHA1&digits=6&period=30"
	if url != want {
		t.Fatalf("otpauth url =\n  %q\nwant\n  %q", url, want)
	}
}
