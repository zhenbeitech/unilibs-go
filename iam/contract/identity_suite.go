package contract

// RunIdentitySuite 锁身份目录面主链路：Register / Count / Get /
// GetByIdentifier / ListByIDs / UpdateProfile（6/17 方法）。
// 共享不变量取两实现语义的交集；实现私有语义（口令强度策略、远端建号推送
// 的悬挂收敛等）由各自测试锁定，不进共享契约。

import (
	"context"
	"testing"

	api "code.zhenbei.tech/unilibs/iam/api"
)

func RunIdentitySuite(t *testing.T, f *Fixture) {
	t.Helper()

	// 建档：产物是 normal 状态的完整身份，字段按请求建档。
	t.Run("register_creates_normal_identity", func(t *testing.T) {
		svc := f.New(t).Service
		ctx := context.Background()
		ident := uid("reg")
		id, err := svc.Register(ctx, &api.RegisterRequest{
			Identifier: ident, Password: registerPassword,
			DisplayName: "TCK 用户", Email: "tck@example.com",
		})
		if err != nil {
			t.Fatalf("register: %v", err)
		}
		if id.ID == "" {
			t.Fatalf("identity id 为空")
		}
		if id.Identifier != ident || id.DisplayName != "TCK 用户" || id.Email != "tck@example.com" {
			t.Fatalf("identity 字段回显不符: %+v", id)
		}
		if id.Status != api.StatusNormal {
			t.Fatalf("新建档 status = %q, want %q（其余状态一律禁止登录）", id.Status, api.StatusNormal)
		}
	})

	// 建档入参校验（共享口径只锁「空值必拒」；口令最小长度是 local 配置项
	// password_min_len、远端模式的权威在服务端，不进共享契约）。
	t.Run("register_validates_input", func(t *testing.T) {
		svc := f.New(t).Service
		ctx := context.Background()
		cases := []struct {
			name string
			req  *api.RegisterRequest
		}{
			{"empty_identifier", &api.RegisterRequest{Password: registerPassword}},
			{"empty_password", &api.RegisterRequest{Identifier: uid("reg")}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := svc.Register(ctx, tc.req); api.StatusCode(err) != 400 {
					t.Fatalf("register %s = %v, want 400", tc.name, err)
				}
			})
		}
	})

	// 标识冲突：同 identifier 重复建档 → 409（远端行以健康服务端为前提；
	// 推送悬挂的收敛语义是远端适配私有分支，由其自身测试锁定）。
	t.Run("register_duplicate_identifier_conflicts", func(t *testing.T) {
		svc := f.New(t).Service
		ctx := context.Background()
		ident := uid("dup")
		if _, err := svc.Register(ctx, &api.RegisterRequest{Identifier: ident, Password: registerPassword}); err != nil {
			t.Fatalf("first register: %v", err)
		}
		_, err := svc.Register(ctx, &api.RegisterRequest{Identifier: ident, Password: registerPassword})
		wantStatus(t, err, 409, "duplicate register")
	})

	// 目录计数（local=身份存储总数 / 远端=影子投影行数——「建档后目录可见」
	// 是共享不变量，计数口径见 api.Service.Count 注释）。
	t.Run("count_tracks_directory", func(t *testing.T) {
		svc := f.New(t).Service
		ctx := context.Background()
		if n, err := svc.Count(ctx); err != nil || n != 0 {
			t.Fatalf("fresh count = %d err=%v, want 0", n, err)
		}
		mustRegister(t, svc, uid("count"))
		if n, err := svc.Count(ctx); err != nil || n != 1 {
			t.Fatalf("count after register = %d err=%v, want 1", n, err)
		}
	})

	// 目录读面：按 ID / 按标识命中，未命中一律 404；ListByIDs 按 Go 契约
	//「命中即返、未命中不占位」（与 Kotlin resolveBatch 的保序占位语义不同，
	// 以 api.IdentityStore 契约为准，不越俎锁序）。
	t.Run("directory_reads_and_misses", func(t *testing.T) {
		svc := f.New(t).Service
		ctx := context.Background()
		a := mustRegister(t, svc, uid("dir-a"))
		b := mustRegister(t, svc, uid("dir-b"))

		got, err := svc.Get(ctx, a.ID)
		if err != nil || got.ID != a.ID || got.Identifier != a.Identifier {
			t.Fatalf("get by id = %+v err=%v, want %q", got, err, a.ID)
		}
		if _, err := svc.Get(ctx, api.NewUUID()); api.StatusCode(err) != 404 {
			t.Fatalf("get unknown id = %v, want 404", err)
		}

		got, err = svc.GetByIdentifier(ctx, a.Identifier)
		if err != nil || got.ID != a.ID {
			t.Fatalf("get by identifier = %+v err=%v, want %q", got, err, a.ID)
		}
		if _, err := svc.GetByIdentifier(ctx, uid("dir-miss")); api.StatusCode(err) != 404 {
			t.Fatalf("get unknown identifier = %v, want 404", err)
		}

		list, err := svc.ListByIDs(ctx, []string{a.ID, api.NewUUID(), b.ID})
		if err != nil {
			t.Fatalf("list by ids: %v", err)
		}
		if len(list) != 2 {
			t.Fatalf("list by ids 命中 %d 条, want 2（未命中不占位）", len(list))
		}
		gotIDs := map[string]bool{}
		for _, id := range list {
			gotIDs[id.ID] = true
		}
		if !gotIDs[a.ID] || !gotIDs[b.ID] {
			t.Fatalf("list by ids = %v, want {%s %s}", gotIDs, a.ID, b.ID)
		}
	})

	// 资料更新：指针字段局部更新 + Attributes 浅合并（既有键不被清、新键并入）。
	t.Run("update_profile_partial_and_attributes_merge", func(t *testing.T) {
		svc := f.New(t).Service
		ctx := context.Background()
		id := mustRegister(t, svc, uid("profile"))
		// 直改既有 Attributes 需经建档携带（UpdateProfile 只做合并）。
		if _, err := svc.UpdateProfile(ctx, id.ID, &api.UpdateProfileRequest{
			Attributes: map[string]any{"keep": "v1", "phone_code": "+86"},
		}); err != nil {
			t.Fatalf("seed attributes: %v", err)
		}

		name := "TCK 新名字"
		out, err := svc.UpdateProfile(ctx, id.ID, &api.UpdateProfileRequest{
			DisplayName: &name,
			Attributes:  map[string]any{"nickname": "阿三"},
		})
		if err != nil {
			t.Fatalf("update profile: %v", err)
		}
		if out.DisplayName != name {
			t.Fatalf("display_name = %q, want %q", out.DisplayName, name)
		}
		if out.Attributes["keep"] != "v1" || out.Attributes["phone_code"] != "+86" {
			t.Fatalf("既有 attributes 被清/被覆盖: %v", out.Attributes)
		}
		if out.Attributes["nickname"] != "阿三" {
			t.Fatalf("新 attribute 未并入: %v", out.Attributes)
		}

		if _, err := svc.UpdateProfile(ctx, api.NewUUID(), &api.UpdateProfileRequest{DisplayName: &name}); api.StatusCode(err) != 404 {
			t.Fatalf("update unknown identity = %v, want 404", err)
		}
	})
}
