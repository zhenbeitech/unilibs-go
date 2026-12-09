package local_test

// 手机号静态加密（2026-10 凭证批次）测试：AES-256-GCM 密文（v1: 前缀，无前缀
// = 存量明文读侧兼容）+ HMAC-SHA256 盲索引等值查询 + 存量幂等回填 RunOnce。
// 语义逐字对齐 Kotlin unilibs-iam 的 AesGcmCredentialCipher /
// HmacSha256BlindIndexCipher / IamPhoneCryptoBackfillRunner（等保 P1 E 线）。

import (
	"context"
	"strings"
	"testing"
	"time"

	api "code.zhenbei.tech/unilibs/iam/api"
	localiam "code.zhenbei.tech/unilibs/iam/local"
)

// newTestPhoneCrypto 构造测试密钥对（32 字节主密钥 + 独立于主密钥的 pepper）。
func newTestPhoneCrypto() *localiam.PhoneCrypto {
	master := make([]byte, 32)
	pepper := make([]byte, 32)
	for i := range master {
		master[i] = byte(i)
		pepper[i] = byte(255 - i)
	}
	return localiam.NewPhoneCrypto(master, pepper)
}

// rawIdentityRow 直读 iam_identities 原始行（绕过模型读侧解密）。
type rawIdentityRow struct {
	ID       string
	Phone    string
	PhoneIdx *string
}

// rawIdentifierRow 直读 iam_identifiers 的行（绕过模型读侧解密）。
type rawIdentifierRow struct {
	ID         string
	IdentityID string
	Type       string
	Value      string
	ValueIdx   *string
	CreatedAt  time.Time
}

// TestPhoneCryptoCipherContract 加密套件纯单元契约（对齐
// AesGcmCredentialCipher/HmacSha256BlindIndexCipher 的冻结语义）：
//   - 密文格式 v1:Base64(IV[12]||ct||tag[16])，同明文两次加密产物不同（随机 IV）；
//   - 解密往返；无 v<数字>: 前缀 = 存量明文原样返回；v2: 前缀不被识别 → 报错；
//   - 篡改/换钥解密失败且错误文案不回显密文原文；
//   - 盲索引确定性输出（同明文恒等）、64 位小写 hex、空/空白输入 → 空串；
//   - pepper 独立于主密钥（换 pepper 全部 idx 作废）；
//   - 主密钥/pepper 非法（缺失或非 32 字节）在首次用钥时 fail-fast。
func TestPhoneCryptoCipherContract(t *testing.T) {
	pc := newTestPhoneCrypto()
	plain := "13800138000"

	ct1, err := pc.Encrypt(plain)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if !strings.HasPrefix(ct1, "v1:") || ct1 == plain {
		t.Fatalf("ciphertext shape = %q, want v1:-prefixed non-plaintext", ct1)
	}
	ct2, _ := pc.Encrypt(plain)
	if ct1 == ct2 {
		t.Fatalf("same plaintext produced identical ciphertext (IV not random)")
	}
	got, err := pc.Decrypt(ct1)
	if err != nil || got != plain {
		t.Fatalf("decrypt roundtrip = %q, %v", got, err)
	}
	// 存量明文（无版本前缀）读侧兼容：原样返回。
	if got, err = pc.Decrypt(plain); err != nil || got != plain {
		t.Fatalf("decrypt legacy plaintext = %q, %v", got, err)
	}
	if s, _ := pc.Encrypt(""); s != "" {
		t.Fatalf("encrypt empty = %q, want empty passthrough", s)
	}
	if s, err := pc.Decrypt(""); err != nil || s != "" {
		t.Fatalf("decrypt empty = %q, %v", s, err)
	}
	// 版本前缀是算法演进点：v2: 不被当前实现识别（为双读迁移预留）。
	if _, err := pc.Decrypt("v2:" + strings.TrimPrefix(ct1, "v1:")); err == nil {
		t.Fatalf("decrypt v2 accepted, want error")
	}
	// 篡改密文 → GCM 认证失败；错误文案不得回显密文。
	tampered := ct1[:len(ct1)-4] + "AAAA"
	_, err = pc.Decrypt(tampered)
	if err == nil {
		t.Fatalf("decrypt tampered accepted, want error")
	}
	if strings.Contains(err.Error(), tampered) {
		t.Fatalf("decrypt error leaks ciphertext: %v", err)
	}

	idx1, err := pc.Index(plain)
	if err != nil {
		t.Fatalf("index: %v", err)
	}
	idx2, _ := pc.Index(plain)
	if idx1 != idx2 || len(idx1) != 64 {
		t.Fatalf("blind index = %q/%q, want deterministic 64-hex", idx1, idx2)
	}
	if strings.ToLower(idx1) != idx1 {
		t.Fatalf("blind index not lowercase hex: %q", idx1)
	}
	if idx1 == plain || strings.Contains(ct1, idx1) {
		t.Fatalf("blind index collides with plaintext/ciphertext")
	}
	if s, err := pc.Index(""); err != nil || s != "" {
		t.Fatalf("index empty = %q, %v", s, err)
	}
	if s, err := pc.Index("   "); err != nil || s != "" {
		t.Fatalf("index blank = %q, %v", s, err)
	}

	// pepper 独立于主密钥：换 pepper 全部 idx 作废（运维手册口径的重算重填前提）。
	otherPepper := make([]byte, 32)
	for i := range otherPepper {
		otherPepper[i] = byte(i + 7)
	}
	pc2 := localiam.NewPhoneCrypto(make([]byte, 32), otherPepper)
	if other, _ := pc2.Index(plain); other == idx1 {
		t.Fatalf("different pepper produced same index")
	}

	// 首次用钥 fail-fast：主密钥/pepper 缺失或非 32 字节。
	bad := localiam.NewPhoneCrypto(make([]byte, 31), make([]byte, 32))
	if _, err := bad.Encrypt(plain); err == nil {
		t.Fatalf("encrypt with 31-byte master accepted, want fail-fast")
	}
	if _, err := bad.Decrypt(ct1); err == nil {
		t.Fatalf("decrypt with 31-byte master accepted, want fail-fast")
	}
	badPepper := localiam.NewPhoneCrypto(make([]byte, 32), nil)
	if _, err := badPepper.Index(plain); err == nil {
		t.Fatalf("index with nil pepper accepted, want fail-fast")
	}
	// 用钥错误文案给出生成指引（可执行报错）。
	if _, err := bad.Encrypt(plain); err == nil || !strings.Contains(err.Error(), "32") {
		t.Fatalf("master key error = %v, want actionable message", err)
	}
}

// TestPhoneCryptoIdentityColumns 身份表 phone 列密文化：写入落密文 + 盲索引
// 同语句落库（对齐 Kotlin「密文与 phone_idx 同语句落库」）；读侧解密回明文；
// UpdateProfile 换号同步更新 idx；清空号把 idx 置 NULL。
func TestPhoneCryptoIdentityColumns(t *testing.T) {
	ctx := context.Background()
	pc := newTestPhoneCrypto()
	db := newIdentDB(t)
	svc, _ := newEngine(t, db, localiam.Config{TokenTTL: time.Hour}, localiam.WithPhoneCrypto(pc))

	reg, err := svc.Register(ctx, &api.RegisterRequest{
		Identifier: "alice", Password: "pass123", Phone: "13800138000",
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	var row rawIdentityRow
	if err := db.Table("iam_identities").Select("id", "phone", "phone_idx").
		Where("id = ?", reg.ID).Scan(&row).Error; err != nil {
		t.Fatalf("raw read: %v", err)
	}
	if !strings.HasPrefix(row.Phone, "v1:") || row.Phone == "13800138000" {
		t.Fatalf("stored phone = %q, want v1: ciphertext", row.Phone)
	}
	if row.PhoneIdx == nil || *row.PhoneIdx != mustIndex(t, pc, "13800138000") {
		t.Fatalf("stored phone_idx = %v, want blind index of plaintext", row.PhoneIdx)
	}
	got, err := svc.Get(ctx, reg.ID)
	if err != nil || got.Phone != "13800138000" {
		t.Fatalf("get phone = %q, %v（读侧应解密回明文）", got.Phone, err)
	}

	// 换号：密文与 idx 同语句更新。
	if _, err := svc.UpdateProfile(ctx, reg.ID, &api.UpdateProfileRequest{Phone: strPtr("13900139000")}); err != nil {
		t.Fatalf("update phone: %v", err)
	}
	if err := db.Table("iam_identities").Select("id", "phone", "phone_idx").
		Where("id = ?", reg.ID).Scan(&row).Error; err != nil {
		t.Fatalf("raw read: %v", err)
	}
	if row.Phone == "13800138000" || !strings.HasPrefix(row.Phone, "v1:") {
		t.Fatalf("after update phone = %q, want re-encrypted", row.Phone)
	}
	if row.PhoneIdx == nil || *row.PhoneIdx != mustIndex(t, pc, "13900139000") {
		t.Fatalf("after update phone_idx = %v", row.PhoneIdx)
	}
	// 清空号：密文空串 + idx 置 NULL。
	if _, err := svc.UpdateProfile(ctx, reg.ID, &api.UpdateProfileRequest{Phone: strPtr("")}); err != nil {
		t.Fatalf("clear phone: %v", err)
	}
	if err := db.Table("iam_identities").Select("id", "phone", "phone_idx").
		Where("id = ?", reg.ID).Scan(&row).Error; err != nil {
		t.Fatalf("raw read: %v", err)
	}
	if row.Phone != "" || row.PhoneIdx != nil {
		t.Fatalf("cleared phone = %q idx = %v, want empty + NULL", row.Phone, row.PhoneIdx)
	}
}

func mustIndex(t *testing.T, pc *localiam.PhoneCrypto, plain string) string {
	t.Helper()
	idx, err := pc.Index(plain)
	if err != nil {
		t.Fatalf("index %q: %v", plain, err)
	}
	return idx
}

// TestPhoneCryptoIdentifierFlow 标识表 phone 行密文化 + 等值查询改走盲索引：
// Link 落密文与 idx；Resolve/Login/ListIdentifiers 对外仍明文；Unlink 按
// 盲索引摘除；非 phone 类型（email）保持明文与 (type,value) 语义不变。
func TestPhoneCryptoIdentifierFlow(t *testing.T) {
	ctx := context.Background()
	pc := newTestPhoneCrypto()
	db := newIdentDB(t)
	svc, _ := newEngine(t, db, localiam.Config{TokenTTL: time.Hour},
		localiam.WithIdentifiers(localiam.NewGormIdentifierStore(db)),
		localiam.WithPhoneCrypto(pc))
	e := svc.(api.EIAMService)

	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "bob", Password: "pass123"}); err != nil {
		t.Fatalf("register: %v", err)
	}
	bob := mustID(t, svc, ctx, "bob")
	if err := e.LinkIdentifier(ctx, bob, api.Identifier{Type: api.IdentifierTypePhone, Value: "13700137000"}); err != nil {
		t.Fatalf("link phone: %v", err)
	}
	var row rawIdentifierRow
	if err := db.Table("iam_identifiers").Select("id", "identity_id", "type", "value", "value_idx", "created_at").
		Where("type = ?", api.IdentifierTypePhone).Scan(&row).Error; err != nil {
		t.Fatalf("raw read: %v", err)
	}
	if !strings.HasPrefix(row.Value, "v1:") || row.Value == "13700137000" {
		t.Fatalf("stored identifier value = %q, want v1: ciphertext", row.Value)
	}
	if row.ValueIdx == nil || *row.ValueIdx != mustIndex(t, pc, "13700137000") {
		t.Fatalf("stored value_idx = %v", row.ValueIdx)
	}

	// 等值查询改走盲索引：登录键 = phone 值，两级解析第二级命中。
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13700137000", Password: "pass123"})
	if err != nil || sess.Principal.Identifier != "bob" {
		t.Fatalf("login by phone = %+v, %v", sess, err)
	}
	// 精确类型解析（idType=phone）同样走盲索引。
	store := localiam.NewGormIdentifierStore(db)
	store.SetPhoneCrypto(pc)
	if id, err := store.Resolve(ctx, api.IdentifierTypePhone, "13700137000"); err != nil || id != bob {
		t.Fatalf("resolve by idx = %q, %v", id, err)
	}
	// 空优先级解析：phone 最高优先（盲索引通道）。
	if id, err := store.Resolve(ctx, "", "13700137000"); err != nil || id != bob {
		t.Fatalf("resolve priority = %q, %v", id, err)
	}
	// ListIdentifiers 对外回明文。
	list, err := e.ListIdentifiers(ctx, bob)
	if err != nil || len(list) != 1 || list[0].Value != "13700137000" {
		t.Fatalf("list identifiers = %+v, %v（对外应回明文）", list, err)
	}

	// 非 phone 类型不受加密影响：明文落库、idx 恒 NULL。
	if err := e.LinkIdentifier(ctx, bob, api.Identifier{Type: api.IdentifierTypeEmail, Value: "bob@corp.example"}); err != nil {
		t.Fatalf("link email: %v", err)
	}
	var emailRow rawIdentifierRow
	if err := db.Table("iam_identifiers").Select("id", "identity_id", "type", "value", "value_idx", "created_at").
		Where("type = ?", api.IdentifierTypeEmail).Scan(&emailRow).Error; err != nil {
		t.Fatalf("raw read email: %v", err)
	}
	if emailRow.Value != "bob@corp.example" || emailRow.ValueIdx != nil {
		t.Fatalf("email row = %+v, want plaintext + NULL idx", emailRow)
	}

	// Unlink 按明文值摘除（内部走盲索引定位）。
	if err := e.UnlinkIdentifier(ctx, bob, api.IdentifierTypePhone, "13700137000"); err != nil {
		t.Fatalf("unlink phone: %v", err)
	}
	list, _ = e.ListIdentifiers(ctx, bob)
	if len(list) != 1 || list[0].Type != api.IdentifierTypeEmail {
		t.Fatalf("after unlink = %+v, want only email", list)
	}
}

// TestPhoneCryptoBlindIndexDedup 双向查重改走盲索引：同 phone 值跨身份 Link →
// 409（应用层预检走 idx）；DB 层 (type, value_idx) 唯一索引兜并发（可空列
// 承载部分唯一：未回填/非 phone 行 idx 为 NULL 不参与唯一性）。
func TestPhoneCryptoBlindIndexDedup(t *testing.T) {
	ctx := context.Background()
	pc := newTestPhoneCrypto()
	db := newIdentDB(t)
	svc, _ := newEngine(t, db, localiam.Config{TokenTTL: time.Hour},
		localiam.WithIdentifiers(localiam.NewGormIdentifierStore(db)),
		localiam.WithPhoneCrypto(pc))
	e := svc.(api.EIAMService)

	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "carol", Password: "pass123"}); err != nil {
		t.Fatalf("register carol: %v", err)
	}
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "dave", Password: "pass123"}); err != nil {
		t.Fatalf("register dave: %v", err)
	}
	carol := mustID(t, svc, ctx, "carol")
	dave := mustID(t, svc, ctx, "dave")
	if err := e.LinkIdentifier(ctx, carol, api.Identifier{Type: api.IdentifierTypePhone, Value: "13600136000"}); err != nil {
		t.Fatalf("link carol phone: %v", err)
	}
	// 同值挂第二身份 → 409（盲索引等值预检命中）。
	if err := e.LinkIdentifier(ctx, dave, api.Identifier{Type: api.IdentifierTypePhone, Value: "13600136000"}); statusCodes(err) != 409 {
		t.Fatalf("duplicate phone link = %v, want 409", err)
	}
	// Register 携带标识的预检同样走盲索引。
	if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: "erin", Password: "pass123",
		Identifiers: []api.Identifier{{Type: api.IdentifierTypePhone, Value: "13600136000"}}}); statusCodes(err) != 409 {
		t.Fatalf("register duplicate phone = %v, want 409", err)
	}

	// DB 层兜并发：(type, value_idx) 唯一——同 idx 第二行必撞；idx NULL 行不参与。
	// （value 各行独立加密——随机 IV 产物不同，不触发 (type, value) 唯一。）
	idx := mustIndex(t, pc, "13500135000")
	if err := db.Exec("INSERT INTO iam_identifiers (id, identity_id, type, value, value_idx, created_at) VALUES ('i-1', ?, 'phone', ?, ?, ?)",
		dave, mustEncrypt(t, pc, "13500135000"), idx, time.Now().UTC()).Error; err != nil {
		t.Fatalf("seed idx row: %v", err)
	}
	if err := db.Exec("INSERT INTO iam_identifiers (id, identity_id, type, value, value_idx, created_at) VALUES ('i-2', ?, 'phone', ?, ?, ?)",
		dave, mustEncrypt(t, pc, "13500135000"), idx, time.Now().UTC()).Error; err == nil {
		t.Fatalf("duplicate (type, value_idx) accepted, want unique violation")
	}
	// NULL idx 行互不冲突（部分唯一语义）。
	if err := db.Exec("INSERT INTO iam_identifiers (id, identity_id, type, value, value_idx, created_at) VALUES ('i-3', ?, 'phone', ?, NULL, ?)",
		dave, mustEncrypt(t, pc, "13500135000"), time.Now().UTC()).Error; err != nil {
		t.Fatalf("NULL idx row rejected: %v", err)
	}
}

func mustEncrypt(t *testing.T, pc *localiam.PhoneCrypto, plain string) string {
	t.Helper()
	ct, err := pc.Encrypt(plain)
	if err != nil {
		t.Fatalf("encrypt %q: %v", plain, err)
	}
	return ct
}

// TestPhoneCryptoZeroValuePlaintext 零值守卫：不装配 WithPhoneCrypto 时
// phone 与 phone 型标识值明文落库、idx 恒 NULL（现行为，逐字节等价）。
func TestPhoneCryptoZeroValuePlaintext(t *testing.T) {
	ctx := context.Background()
	db := newIdentDB(t)
	svc, _ := newEngine(t, db, localiam.Config{TokenTTL: time.Hour},
		localiam.WithIdentifiers(localiam.NewGormIdentifierStore(db)))

	reg, err := svc.Register(ctx, &api.RegisterRequest{
		Identifier: "frank", Password: "pass123", Phone: "13811112222",
		Identifiers: []api.Identifier{{Type: api.IdentifierTypePhone, Value: "13811112222"}},
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	var irow rawIdentityRow
	if err := db.Table("iam_identities").Select("id", "phone", "phone_idx").
		Where("id = ?", reg.ID).Scan(&irow).Error; err != nil {
		t.Fatalf("raw read identity: %v", err)
	}
	if irow.Phone != "13811112222" || irow.PhoneIdx != nil {
		t.Fatalf("plaintext mode identity row = %+v", irow)
	}
	var drow rawIdentifierRow
	if err := db.Table("iam_identifiers").Select("id", "identity_id", "type", "value", "value_idx", "created_at").
		Where("type = ?", api.IdentifierTypePhone).Scan(&drow).Error; err != nil {
		t.Fatalf("raw read identifier: %v", err)
	}
	if drow.Value != "13811112222" || drow.ValueIdx != nil {
		t.Fatalf("plaintext mode identifier row = %+v", drow)
	}
	// 明文等值查询照常工作。
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13811112222", Password: "pass123"})
	if err != nil || sess.Principal.Identifier != "frank" {
		t.Fatalf("plaintext login by phone = %+v, %v", sess, err)
	}
}

// TestRunPhoneCryptoBackfill 存量回填 RunOnce（对齐 IamPhoneCryptoBackfillRunner）：
// 只扫 idx IS NULL、密文与 idx 同语句回写、条件更新兜并发（幂等：重跑零迁移）；
// 版本化缺 idx 异常行按解密值补算 idx 不重加密；phone 型标识行撞唯一索引时
// 自愈删败者行（保留 created_at 较早者——Kotlin 保留最小 id 的「先到先得」
// 口径，Go 主键为随机 UUID 无时序，改以 created_at 承载）；空号行跳过不卡死。
func TestRunPhoneCryptoBackfill(t *testing.T) {
	ctx := context.Background()
	pc := newTestPhoneCrypto()
	db := newIdentDB(t)

	// 阶段一：以明文模式写入存量行（模拟未装配加密的历史库）。
	plainSvc, _ := newEngine(t, db, localiam.Config{TokenTTL: time.Hour},
		localiam.WithIdentifiers(localiam.NewGormIdentifierStore(db)))
	plainE := plainSvc.(api.EIAMService)
	alice, err := plainSvc.Register(ctx, &api.RegisterRequest{
		Identifier: "alice", Password: "pass123", Phone: "13800138000",
	})
	if err != nil {
		t.Fatalf("register alice: %v", err)
	}
	// bob 无 phone（空号行——回填扫描应排除，不卡死）。
	if _, err := plainSvc.Register(ctx, &api.RegisterRequest{Identifier: "bob", Password: "pass123"}); err != nil {
		t.Fatalf("register bob: %v", err)
	}
	if err := plainE.LinkIdentifier(ctx, alice.ID, api.Identifier{Type: api.IdentifierTypePhone, Value: "13700137000"}); err != nil {
		t.Fatalf("link alice phone: %v", err)
	}

	// 版本化缺 idx 异常行：密文在库但 idx 为 NULL（手工构造）。
	ct, err := pc.Encrypt("13500135000")
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if err := db.Exec("INSERT INTO iam_identities (id, identifier, display_name, email, phone, avatar, status, password_hash, attributes, created_at, updated_at, backend_tier, principal_type, phone_idx) VALUES ('id-legacy-ct', 'legacy', '', '', ?, '', 'normal', '', NULL, ?, ?, '', 'user', NULL)",
		ct, time.Now().UTC(), time.Now().UTC()).Error; err != nil {
		t.Fatalf("seed versioned identity row: %v", err)
	}

	// 阶段二：装配加密的引擎 + 回填。
	cryptoSvc, _ := newEngine(t, db, localiam.Config{TokenTTL: time.Hour},
		localiam.WithIdentifiers(localiam.NewGormIdentifierStore(db)),
		localiam.WithPhoneCrypto(pc))
	_ = cryptoSvc
	res, err := localiam.RunPhoneCryptoBackfill(ctx, db, pc)
	if err != nil {
		t.Fatalf("backfill: %v", err)
	}
	// alice 的 phone + 手工版本化行 = 2；标识表 1 行。
	if res.IdentityRowsMigrated != 2 || res.IdentifierRowsMigrated != 1 {
		t.Fatalf("backfill result = %+v, want {2 1}", res)
	}

	var irow rawIdentityRow
	if err := db.Table("iam_identities").Select("id", "phone", "phone_idx").
		Where("id = ?", alice.ID).Scan(&irow).Error; err != nil {
		t.Fatalf("raw read: %v", err)
	}
	if !strings.HasPrefix(irow.Phone, "v1:") || irow.PhoneIdx == nil || *irow.PhoneIdx != mustIndex(t, pc, "13800138000") {
		t.Fatalf("backfilled identity row = %+v", irow)
	}
	// 版本化行：密文原样（不重加密），仅补 idx。
	var vrow rawIdentityRow
	if err := db.Table("iam_identities").Select("id", "phone", "phone_idx").
		Where("id = ?", "id-legacy-ct").Scan(&vrow).Error; err != nil {
		t.Fatalf("raw read versioned: %v", err)
	}
	if vrow.Phone != ct {
		t.Fatalf("versioned row re-encrypted: %q → %q（应保持原密文只补 idx）", ct, vrow.Phone)
	}
	if vrow.PhoneIdx == nil || *vrow.PhoneIdx != mustIndex(t, pc, "13500135000") {
		t.Fatalf("versioned row idx = %v", vrow.PhoneIdx)
	}
	var drow rawIdentifierRow
	if err := db.Table("iam_identifiers").Select("id", "identity_id", "type", "value", "value_idx", "created_at").
		Where("type = ?", api.IdentifierTypePhone).Scan(&drow).Error; err != nil {
		t.Fatalf("raw read identifier: %v", err)
	}
	if !strings.HasPrefix(drow.Value, "v1:") || drow.ValueIdx == nil || *drow.ValueIdx != mustIndex(t, pc, "13700137000") {
		t.Fatalf("backfilled identifier row = %+v", drow)
	}

	// 回填后：加密引擎可用 phone 登录（盲索引等值通道）。
	sess, err := cryptoSvc.Login(ctx, &api.LoginRequest{Identifier: "13700137000", Password: "pass123"})
	if err != nil || sess.Principal.Identifier != "alice" {
		t.Fatalf("login by backfilled phone = %+v, %v", sess, err)
	}

	// 幂等：重跑零迁移、零自愈。
	res2, err := localiam.RunPhoneCryptoBackfill(ctx, db, pc)
	if err != nil {
		t.Fatalf("backfill rerun: %v", err)
	}
	if res2.IdentityRowsMigrated != 0 || res2.IdentifierRowsMigrated != 0 || res2.DuplicateRowsResolved != 0 {
		t.Fatalf("backfill rerun = %+v, want all zero（幂等）", res2)
	}
}

// TestRunPhoneCryptoBackfillSelfHeal 撞盲索引唯一索引的自愈：存量明文行与
// 加密窗口内新写的同值行并存（(type,value) 不拦密文），回填明文行时撞
// (type,value_idx) → 删败者行（created_at 较晚者），保留先到者，下次重跑归零。
func TestRunPhoneCryptoBackfillSelfHeal(t *testing.T) {
	ctx := context.Background()
	pc := newTestPhoneCrypto()
	db := newIdentDB(t)

	early := time.Now().UTC().Add(-time.Hour)
	late := time.Now().UTC()
	// 存量明文行（早到，胜者）。
	if err := db.Exec("INSERT INTO iam_identifiers (id, identity_id, type, value, value_idx, created_at) VALUES ('i-early', 'u1', 'phone', '13800138000', NULL, ?)",
		early).Error; err != nil {
		t.Fatalf("seed early: %v", err)
	}
	// 加密窗口内写入的密文行（晚到，败者）。
	ct, _ := pc.Encrypt("13800138000")
	idx := mustIndex(t, pc, "13800138000")
	if err := db.Exec("INSERT INTO iam_identifiers (id, identity_id, type, value, value_idx, created_at) VALUES ('i-late', 'u2', 'phone', ?, ?, ?)",
		ct, idx, late).Error; err != nil {
		t.Fatalf("seed late: %v", err)
	}
	res, err := localiam.RunPhoneCryptoBackfill(ctx, db, pc)
	if err != nil {
		t.Fatalf("backfill: %v", err)
	}
	if res.DuplicateRowsResolved != 1 {
		t.Fatalf("duplicates resolved = %d, want 1", res.DuplicateRowsResolved)
	}
	// 败者行已删；胜者行本轮保持明文（对齐 Kotlin「当前行 value_idx 仍空、
	// 下批重选自然重试」——批未满时本轮收口，下次调用重试）。
	var n int64
	if err := db.Table("iam_identifiers").Where("id = ?", "i-late").Count(&n).Error; err != nil || n != 0 {
		t.Fatalf("loser row survives: %d, %v", n, err)
	}
	var pending rawIdentifierRow
	if err := db.Table("iam_identifiers").Select("id", "identity_id", "type", "value", "value_idx", "created_at").
		Where("id = ?", "i-early").Scan(&pending).Error; err != nil {
		t.Fatalf("raw read winner: %v", err)
	}
	if pending.Value != "13800138000" || pending.ValueIdx != nil {
		t.Fatalf("winner row = %+v, want still plaintext pending retry", pending)
	}
	// 第二轮：胜者行回填为密文 + idx。
	res2, err := localiam.RunPhoneCryptoBackfill(ctx, db, pc)
	if err != nil {
		t.Fatalf("backfill rerun: %v", err)
	}
	if res2.IdentifierRowsMigrated != 1 || res2.DuplicateRowsResolved != 0 {
		t.Fatalf("backfill rerun = %+v, want {migrated:1 resolved:0}", res2)
	}
	var winner rawIdentifierRow
	if err := db.Table("iam_identifiers").Select("id", "identity_id", "type", "value", "value_idx", "created_at").
		Where("id = ?", "i-early").Scan(&winner).Error; err != nil {
		t.Fatalf("raw read winner: %v", err)
	}
	if winner.ValueIdx == nil || *winner.ValueIdx != idx || !strings.HasPrefix(winner.Value, "v1:") {
		t.Fatalf("winner row = %+v, want encrypted + idx", winner)
	}
	// 第三轮归零（自愈与回填均一次性）。
	res3, err := localiam.RunPhoneCryptoBackfill(ctx, db, pc)
	if err != nil || res3.DuplicateRowsResolved != 0 || res3.IdentifierRowsMigrated != 0 {
		t.Fatalf("rerun = %+v, %v, want zero（幂等）", res3, err)
	}
}

// TestRunPhoneCryptoBackfillColumnMissing 迁移未应用（列缺失）时回填报错
// 不静默（对齐 Kotlin「job-server 先启动」场景的失败语义：结束本轮、下次重试）。
func TestRunPhoneCryptoBackfillColumnMissing(t *testing.T) {
	ctx := context.Background()
	db := newIdentDB(t)
	// 手工删掉 phone_idx/value_idx 列模拟 0006 未应用（sqlite 重建表）。
	if err := db.Exec("ALTER TABLE iam_identities DROP COLUMN phone_idx").Error; err != nil {
		t.Fatalf("drop column: %v", err)
	}
	if _, err := localiam.RunPhoneCryptoBackfill(ctx, db, newTestPhoneCrypto()); err == nil {
		t.Fatalf("backfill without migration accepted, want error")
	}
}
