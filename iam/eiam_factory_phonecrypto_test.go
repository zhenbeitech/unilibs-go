package iam_test

// 手机号静态加密（2026-10 凭证批次）工厂装配测试：Deps.PhoneCrypto 非 nil →
// localiam.WithPhoneCrypto（默认 GORM store 的 phone 列与 phone 型标识值密文化、
// 等值查询走盲索引）；零值 = 不装配（明文落库，现行为）。

import (
	"context"
	"strings"
	"testing"

	iam "code.zhenbei.tech/unilibs/iam"
	api "code.zhenbei.tech/unilibs/iam/api"
	localiam "code.zhenbei.tech/unilibs/iam/local"
)

// newPhoneCryptoKeys 构造 32 字节测试密钥对（主密钥与 pepper 相互独立）。
func newPhoneCryptoKeys() (*localiam.PhoneCrypto, []byte, []byte) {
	master := make([]byte, 32)
	pepper := make([]byte, 32)
	for i := range master {
		master[i] = byte(i * 3)
		pepper[i] = byte(200 - i)
	}
	return localiam.NewPhoneCrypto(master, pepper), master, pepper
}

func TestFactoryPhoneCryptoAssembled(t *testing.T) {
	ctx := context.Background()
	db := newSQLite(t)
	if err := db.AutoMigrate(&localiam.IdentifierModel{}); err != nil {
		t.Fatalf("migrate identifiers: %v", err)
	}
	pc, _, _ := newPhoneCryptoKeys()
	svc, err := iam.New(iam.Config{}, iam.Deps{
		DB:              db,
		IdentifierStore: localiam.NewGormIdentifierStore(db),
		PhoneCrypto:     pc,
	})
	if err != nil {
		t.Fatalf("new: %v", err)
	}

	reg, err := svc.Register(ctx, &api.RegisterRequest{
		Identifier: "nina", Password: "pass123", Phone: "13800138000",
		Identifiers: []api.Identifier{{Type: api.IdentifierTypePhone, Value: "13700137000"}},
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	// 落库即密文：两表均 v1: 前缀 + 盲索引同语句落库。
	var irow struct {
		Phone    string
		PhoneIdx *string
	}
	if err := db.Table("iam_identities").Select("phone", "phone_idx").
		Where("id = ?", reg.ID).Scan(&irow).Error; err != nil {
		t.Fatalf("raw read identity: %v", err)
	}
	idx, _ := pc.Index("13800138000")
	if !strings.HasPrefix(irow.Phone, "v1:") || irow.PhoneIdx == nil || *irow.PhoneIdx != idx {
		t.Fatalf("identity row = %+v, want v1: ciphertext + blind index", irow)
	}
	var drow struct {
		Value    string
		ValueIdx *string
	}
	if err := db.Table("iam_identifiers").Select("value", "value_idx").
		Where("type = ?", api.IdentifierTypePhone).Scan(&drow).Error; err != nil {
		t.Fatalf("raw read identifier: %v", err)
	}
	didx, _ := pc.Index("13700137000")
	if !strings.HasPrefix(drow.Value, "v1:") || drow.ValueIdx == nil || *drow.ValueIdx != didx {
		t.Fatalf("identifier row = %+v, want v1: ciphertext + blind index", drow)
	}
	// 对外面明文；登录走盲索引。
	got, err := svc.Get(ctx, reg.ID)
	if err != nil || got.Phone != "13800138000" {
		t.Fatalf("get phone = %q, %v", got.Phone, err)
	}
	sess, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13700137000", Password: "pass123"})
	if err != nil || sess.Principal.Identifier != "nina" {
		t.Fatalf("login by phone = %+v, %v", sess, err)
	}
}

func TestFactoryPhoneCryptoZeroValue(t *testing.T) {
	ctx := context.Background()
	db := newSQLite(t)
	if err := db.AutoMigrate(&localiam.IdentifierModel{}); err != nil {
		t.Fatalf("migrate identifiers: %v", err)
	}
	svc, err := iam.New(iam.Config{}, iam.Deps{
		DB:              db,
		IdentifierStore: localiam.NewGormIdentifierStore(db),
	})
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	reg, err := svc.Register(ctx, &api.RegisterRequest{
		Identifier: "oscar", Password: "pass123", Phone: "13811112222",
	})
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	var row struct {
		Phone    string
		PhoneIdx *string
	}
	if err := db.Table("iam_identities").Select("phone", "phone_idx").
		Where("id = ?", reg.ID).Scan(&row).Error; err != nil {
		t.Fatalf("raw read: %v", err)
	}
	if row.Phone != "13811112222" || row.PhoneIdx != nil {
		t.Fatalf("zero-value row = %+v, want plaintext + NULL idx", row)
	}
}

// TestFactoryPhoneCryptoBackfillWiring 回填与装配同一把钥匙的推荐接线：
// 存量明文行 → localiam.RunPhoneCryptoBackfill → 登录键恢复（盲索引通道）。
func TestFactoryPhoneCryptoBackfillWiring(t *testing.T) {
	ctx := context.Background()
	db := newSQLite(t)
	if err := db.AutoMigrate(&localiam.IdentifierModel{}); err != nil {
		t.Fatalf("migrate identifiers: %v", err)
	}
	// 明文模式先写存量（模拟历史库）。
	plainSvc, err := iam.New(iam.Config{}, iam.Deps{
		DB:              db,
		IdentifierStore: localiam.NewGormIdentifierStore(db),
	})
	if err != nil {
		t.Fatalf("new plain: %v", err)
	}
	if _, err := plainSvc.Register(ctx, &api.RegisterRequest{
		Identifier: "pete", Password: "pass123", Phone: "13600136000",
		Identifiers: []api.Identifier{{Type: api.IdentifierTypePhone, Value: "13600136000"}},
	}); err != nil {
		t.Fatalf("register plain: %v", err)
	}
	// 启用加密：宿主 main 在启动 HTTP 前最早回填，再装配服务。
	pc, _, _ := newPhoneCryptoKeys()
	if _, err := localiam.RunPhoneCryptoBackfill(ctx, db, pc); err != nil {
		t.Fatalf("backfill: %v", err)
	}
	svc, err := iam.New(iam.Config{}, iam.Deps{
		DB:              db,
		IdentifierStore: localiam.NewGormIdentifierStore(db),
		PhoneCrypto:     pc,
	})
	if err != nil {
		t.Fatalf("new crypto: %v", err)
	}
	if _, err := svc.Login(ctx, &api.LoginRequest{Identifier: "13600136000", Password: "pass123"}); err != nil {
		t.Fatalf("login by backfilled phone: %v", err)
	}
}
