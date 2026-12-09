package local

// 手机号静态加密套件（2026-10 凭证批次，语义逐字对齐 Kotlin unilibs-iam 的
// AesGcmCredentialCipher / HmacSha256BlindIndexCipher——等保 P1 E 线「登录键
// 列加密 + 盲索引」）：
//   - 密文格式（冻结契约）v1:Base64( IV[12] || GCM-ct || GCM-tag[16] )——
//     v1 = AES-256-GCM 主密钥直用，刻意不做 DEK 信封；换 KMS/合规产品时以
//     v2: 起步、解密端按前缀分派，v1: 行原地可读；
//   - SecureRandom 每次新 IV：同明文两次加密产物不同，密文不可等值比较——
//     等值查询面由盲索引补上（HMAC-SHA256 小写 hex、确定性输出）；
//   - 无 v<数字>: 前缀 = 存量明文，读侧原样返回（懒迁移兼容）；v2:..v9:
//     前缀但本实现不识别 → 报错（为双读迁移预留）；
//   - pepper 独立于加密主密钥：两者泄露面不同（可逆解密 vs 字典穷举还原），
//     分离使轮换互不牵连，且盲索引密钥永不参与解密。换 pepper = 全部 *_idx
//     列作废，须重算重填（运维手册口径）；
//   - 密钥 fail-fast 选「首次使用」：构造不校验（测试与无凭据场景大量启动
//     进程但极少触达凭据列，启动即炸会打断冒烟与测试面），首次实际用钥时
//     校验 32 字节并给出可执行指引；
//   - 错误文案不回显密文/明文原文（异常消息可能进日志/响应）。

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode"
)

// 密文格式常量（v1 = AES-256-GCM；版本前缀是算法演进点）。
const (
	phoneCryptoVersionPrefix = "v1:"
	phoneCryptoIVLen         = 12 // GCM 标准 IV 长度
	phoneCryptoTagLen        = 16 // 128-bit 认证标签
	phoneCryptoKeyLen        = 32 // AES-256 / HMAC-SHA256 推荐 256-bit pepper
	phoneCryptoIdxHexLen     = 64 // SHA-256 输出 = 256 bit = 64 个小写 hex 字符
)

// 密钥非法的可执行指引（对齐 Kotlin DEFAULT_*_KEY_INVALID_MESSAGE：生成命令、
// 注入方式、禁止入库）。生成：openssl rand -base64 32。
const (
	phoneCryptoMasterKeyInvalid = "手机号加密主密钥未配置或非法：需 32 字节 AES-256 密钥" +
		"（生成 openssl rand -base64 32）。密钥经环境变量或安全配置注入，禁止写入任何配置文件入库。"
	phoneCryptoPepperInvalid = "手机号盲索引 pepper 未配置或非法：需 32 字节 HMAC-SHA256 密钥" +
		"（生成 openssl rand -base64 32，独立于加密主密钥）。密钥经环境变量或安全配置注入，禁止写入任何配置文件入库。"
	phoneCryptoDecryptFailed = "手机号密文解密失败：密文损坏或密钥不匹配"
)

// PhoneCrypto 是手机号静态加密套件：AES-256-GCM 密文 + HMAC-SHA256 盲索引。
// 构造后不可变；masterKey 与 pepper 均做防御性拷贝，无任何对外暴露面。
type PhoneCrypto struct {
	masterKey []byte
	pepper    []byte
}

// NewPhoneCrypto 构造加密套件。构造不校验密钥（首次用钥时 fail-fast，
// 见文件头）；masterKey 与 pepper 必须相互独立（各 32 字节）。
func NewPhoneCrypto(masterKey, pepper []byte) *PhoneCrypto {
	return &PhoneCrypto{
		masterKey: append([]byte(nil), masterKey...),
		pepper:    append([]byte(nil), pepper...),
	}
}

// Encrypt 加密明文："" 原样返回（Go 侧 phone 列 NOT NULL，空串 = 未设置，
// 无加密意义）；输出 v1:Base64(IV||ct||tag)。同明文两次加密产物不同。
func (c *PhoneCrypto) Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	key, err := c.ensureMasterKey()
	if err != nil {
		return "", err
	}
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	iv := make([]byte, phoneCryptoIVLen)
	if _, err := rand.Read(iv); err != nil {
		return "", fmt.Errorf("iam: 手机号加密 IV 生成失败: %w", err)
	}
	sealed := gcm.Seal(nil, iv, []byte(plaintext), nil)
	payload := make([]byte, 0, len(iv)+len(sealed))
	payload = append(payload, iv...)
	payload = append(payload, sealed...)
	return phoneCryptoVersionPrefix + base64.StdEncoding.EncodeToString(payload), nil
}

// Decrypt 解密存量值："" 原样返回；无版本前缀 = 存量明文原样返回（懒迁移
// 读侧兼容）；v1: 解密；其他版本号不被识别 → 报错（双读迁移预留点）。
// 解密失败（密文损坏/密钥不匹配/非法 Base64）统一口径，不回显密文原文。
func (c *PhoneCrypto) Decrypt(stored string) (string, error) {
	if stored == "" {
		return "", nil
	}
	if !isVersionedCiphertext(stored) {
		return stored, nil
	}
	if version := stored[1]; version != '1' {
		return "", fmt.Errorf("iam: 手机号密文版本 v%c: 不被当前实现识别，请升级加密库或按升级说明迁移（版本前缀为算法演进点）", version)
	}
	key, err := c.ensureMasterKey()
	if err != nil {
		return "", err
	}
	payload, err := base64.StdEncoding.DecodeString(stored[len(phoneCryptoVersionPrefix):])
	if err != nil {
		return "", errors.New("iam: " + phoneCryptoDecryptFailed)
	}
	if len(payload) < phoneCryptoIVLen+phoneCryptoTagLen {
		return "", errors.New("iam: " + phoneCryptoDecryptFailed)
	}
	gcm, err := newGCM(key)
	if err != nil {
		return "", err
	}
	plain, err := gcm.Open(nil, payload[:phoneCryptoIVLen],
		payload[phoneCryptoIVLen:], nil)
	if err != nil {
		return "", errors.New("iam: " + phoneCryptoDecryptFailed)
	}
	return string(plain), nil
}

// Index 计算盲索引（HMAC-SHA256 小写 hex，64 字符）：确定性输出——同明文
// 同 pepper 恒等，密文（随机 IV）不可等值比较，等值查询面由本方法补上。
// 空/空白输入 → ""（无索引可算，落 NULL）。
func (c *PhoneCrypto) Index(plaintext string) (string, error) {
	if strings.TrimSpace(plaintext) == "" {
		return "", nil
	}
	if len(c.pepper) != phoneCryptoKeyLen {
		return "", errors.New("iam: " + phoneCryptoPepperInvalid)
	}
	mac := hmac.New(sha256.New, c.pepper)
	mac.Write([]byte(plaintext))
	hex := fmt.Sprintf("%x", mac.Sum(nil))
	if len(hex) != phoneCryptoIdxHexLen {
		return "", fmt.Errorf("iam: 盲索引输出宽度异常: %d", len(hex))
	}
	return hex, nil
}

// ensureMasterKey 首次实际用钥时校验（构造不校验）：缺失或非 32 字节即
// fail-fast，消息为可执行配置指引。
func (c *PhoneCrypto) ensureMasterKey() ([]byte, error) {
	if len(c.masterKey) != phoneCryptoKeyLen {
		return nil, errors.New("iam: " + phoneCryptoMasterKeyInvalid)
	}
	return c.masterKey, nil
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// isVersionedCiphertext 与 Kotlin AesGcmCredentialCipher 的版本前缀判定同形：
// v + 单个数字 + ':' 开头才算版本化密文；其余（含大写 V、v12: 等）一律视为
// 存量明文。
func isVersionedCiphertext(stored string) bool {
	return len(stored) >= len(phoneCryptoVersionPrefix) &&
		stored[0] == 'v' && unicode.IsDigit(rune(stored[1])) && stored[2] == ':'
}

// PhoneCryptoStore 是存储的可选加密通道（localiam.WithPhoneCrypto 构造后注入）：
// 默认 GORM store（身份/标识）已实现；自备存储实现本接口即获得同一装配——
// 未实现时 WithPhoneCrypto 对其无效果（该存储自行决定明文/密文口径，README
// 「凭证与静态加密」节写明合规边界）。
type PhoneCryptoStore interface {
	SetPhoneCrypto(pc *PhoneCrypto)
}
