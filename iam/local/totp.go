package local

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

// TotpService 是 RFC 6238 TOTP 的纯实现（2026-10 MFA 批次，参数与容差逐字
// 对齐 Kotlin IamTotpService——语义权威）：SHA1 / 6 位 / 30s 步长（认证器 App
// 的通用参数集），verify 容忍 ±1 步（±30s）时钟漂移，比对走
// crypto/subtle.ConstantTimeCompare（恒时，防时序侧信道）。纯标准库
// （crypto/hmac + encoding/base32），不引第三方依赖。
//
// 无状态零值可用（对齐 Kotlin @Component 单例形态；Go 侧无需注入）。
type TotpService struct{}

const (
	totpStepSeconds = int64(30)
	totpDigits      = 6
	totpSecretBytes = 20 // 20 随机字节 → Base32 后 32 字符（认证器展示友好）
	totpAllowedSkew = 1  // 验证容忍的步长偏移（±1 步 = ±30s）
)

// base32NoPadding 是 RFC 4648 Base32 无填充编解码器（与 Kotlin 自实现的
// 字节输出逐字节等价）。
var base32NoPadding = base32.NewEncoding("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567").WithPadding(base32.NoPadding)

// GenerateSecret 生成新密钥：20 随机字节 → Base32（32 字符，无填充）。
func (TotpService) GenerateSecret() string {
	raw := make([]byte, totpSecretBytes)
	if _, err := rand.Read(raw); err != nil {
		// 密钥源枯竭属不可运行环境：fail-fast（对齐 Kotlin 对
		// GeneralSecurityException 的 IllegalStateException 收口）。
		panic(fmt.Sprintf("iam/totp: 系统随机源不可用: %v", err))
	}
	return base32NoPadding.EncodeToString(raw)
}

// OtpauthURL 生成标准 otpauth 迁移 URL（认证器扫码导入用）：label 段为
// "issuer:accountName" 的百分号编码（保留集与空格→%20 对齐 Kotlin
// URLEncoder.replace("+", "%20") 的输出）。
func (TotpService) OtpauthURL(secret, accountName, issuer string) string {
	return "otpauth://totp/" + otpauthEscape(issuer+":"+accountName) +
		"?secret=" + secret +
		"&issuer=" + otpauthEscape(issuer) +
		"&algorithm=SHA1&digits=" + fmt.Sprint(totpDigits) + "&period=" + fmt.Sprint(totpStepSeconds)
}

// otpauthEscape 是 otpauth 段的百分号编码：字母数字与 . - * _ 原样，空格
// 转 %20（Java URLEncoder 的 + 号语义不变体），其余 %XY 大写 hex。
func otpauthEscape(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9',
			c == '.', c == '-', c == '*', c == '_':
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// Verify 校验动态码（±1 步容错）；secret/code 任一为空或格式不符即 false。
// 每个候选步长的比对走 ConstantTimeCompare（恒时）。
func (TotpService) Verify(base32Secret, code string, now time.Time) bool {
	if strings.TrimSpace(base32Secret) == "" || len(code) != totpDigits {
		return false
	}
	for _, c := range code {
		if c < '0' || c > '9' {
			return false
		}
	}
	key, err := totpDecodeSecret(base32Secret)
	if err != nil {
		return false
	}
	step := now.Unix() / totpStepSeconds
	for skew := -totpAllowedSkew; skew <= totpAllowedSkew; skew++ {
		want := totpHOTP(key, step+int64(skew))
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			return true
		}
	}
	return false
}

// CurrentCode 供测试/展示用的当前期望码（生产验证不经过此路径）。
func (TotpService) CurrentCode(base32Secret string, now time.Time) string {
	key, err := totpDecodeSecret(base32Secret)
	if err != nil {
		return ""
	}
	return totpHOTP(key, now.Unix()/totpStepSeconds)
}

// totpDecodeSecret 解码 Base32 密钥（预清洗对齐 Kotlin base32Decode：去空白
// 与填充符、统一大写；非法字符报错）。
func totpDecodeSecret(input string) ([]byte, error) {
	clean := strings.ToUpper(strings.NewReplacer(
		"=", "", " ", "", "\t", "", "\n", "", "\r", "").Replace(input))
	return base32NoPadding.DecodeString(clean)
}

// totpHOTP 是 RFC 4226 §5.3：HMAC-SHA1 → 动态截断 → 6 位十进制（前导零保留）。
func totpHOTP(key []byte, step int64) string {
	mac := hmac.New(sha1.New, key)
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac.Write(counter[:])
	digest := mac.Sum(nil)
	offset := digest[len(digest)-1] & 0x0F
	val := (uint32(digest[offset]&0x7F) << 24) |
		(uint32(digest[offset+1]) << 16) |
		(uint32(digest[offset+2]) << 8) |
		uint32(digest[offset+3])
	modulus := uint32(1)
	for i := 0; i < totpDigits; i++ {
		modulus *= 10
	}
	return fmt.Sprintf("%0*d", totpDigits, val%modulus)
}
