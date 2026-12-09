package iam_test

import (
	"testing"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"

	iam "code.zhenbei.tech/unilibs/iam"
	localiam "code.zhenbei.tech/unilibs/iam/local"
)

// 工厂（模式选择）测试。

func newSQLite(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	if err := db.AutoMigrate(&localiam.IdentityModel{}, &localiam.SessionModel{}, &localiam.RoleAssignmentModel{}); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return db
}

func TestFactoryDefaultsToLocalOpaque(t *testing.T) {
	svc, err := iam.New(iam.Config{Mode: ""}, iam.Deps{DB: newSQLite(t)}) // 缺省 = local
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	engine, ok := svc.(*localiam.Engine)
	if !ok {
		t.Fatalf("factory returned %T, want *localiam.Engine", svc)
	}
	if engine.TokenMode() != localiam.TokenModeOpaque {
		t.Fatalf("token mode = %q, want opaque", engine.TokenMode())
	}
}

func TestFactoryJWTAndErrors(t *testing.T) {
	db := newSQLite(t)

	svc, err := iam.New(iam.Config{Mode: iam.ModeLocal,
		Local: localiam.Config{TokenMode: localiam.TokenModeJWT, JWTSecret: "s"}}, iam.Deps{DB: db})
	if err != nil {
		t.Fatalf("jwt factory: %v", err)
	}
	if engine, ok := svc.(*localiam.Engine); !ok || engine.TokenMode() != localiam.TokenModeJWT {
		t.Fatalf("jwt mode not selected")
	}

	// jwt 模式缺密钥 → 构造期报错。
	if _, err := iam.New(iam.Config{Local: localiam.Config{TokenMode: localiam.TokenModeJWT}}, iam.Deps{DB: db}); err == nil {
		t.Fatalf("jwt without secret must fail")
	}
	// 未知模式 → 报错。
	if _, err := iam.New(iam.Config{Mode: "kerberos"}, iam.Deps{DB: db}); err == nil {
		t.Fatalf("unknown mode must fail")
	}
	// 无存储无 DB → 报错。
	if _, err := iam.New(iam.Config{}, iam.Deps{}); err == nil {
		t.Fatalf("no store and no db must fail")
	}
}
