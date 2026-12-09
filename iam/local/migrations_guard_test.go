package local_test

// iam 迁移文件守卫（独立评审 2026-10-06 修复项 2 的可执行部分）：迁移执行器
// base.UpMigrations 以 (domain, version) 记版且 applied>0 即跳过——同域同版本
// 前缀的两个文件必有一个被静默吞掉（初稿 0003_eiam 与既有 0003_login_failures
// 同占版本 3，即此类缺陷）。本守卫在 embed 层静态执法：
//   1. 每个方言目录内版本前缀唯一；
//   2. pg 与 mysql 文件清单镜像（方言分叉必须成对出现）；
//   3. 文件非空且以换行收尾（截断的 SQL 只能上线路径暴露，这里至少拦空文件）。
// pg/mysql 服务端的执行冒烟（fresh+upgrade 实跑）仍需 CI 环境（起两个库），
// 本仓测试环境无服务端，未覆盖——见 DESIGN-EIAM §8 评审修复记录。

import (
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"testing"

	localiam "code.zhenbei.tech/unilibs/iam/local"
)

func migrationEntries(t *testing.T, dialect string) []string {
	t.Helper()
	dir, err := fs.Sub(localiam.MigrationsFS, "migrations/"+dialect)
	if err != nil {
		t.Fatalf("sub %s: %v", dialect, err)
	}
	entries, err := fs.Glob(dir, "*.up.sql")
	if err != nil {
		t.Fatalf("glob %s: %v", dialect, err)
	}
	sort.Strings(entries)
	if len(entries) == 0 {
		t.Fatalf("dialect %s has no migrations", dialect)
	}
	return entries
}

func TestMigrationsVersionUniquePerDialect(t *testing.T) {
	for _, dialect := range []string{"pg", "mysql"} {
		seen := map[int64]string{}
		for _, name := range migrationEntries(t, dialect) {
			version, err := strconv.ParseInt(strings.SplitN(name, "_", 2)[0], 10, 64)
			if err != nil {
				t.Fatalf("%s/%s: bad version prefix: %v", dialect, name, err)
			}
			if prev, dup := seen[version]; dup {
				t.Fatalf("%s: version %d occupied by both %s and %s —"+
					" base.UpMigrations 按 (domain,version) 记版必静默吞掉一份",
					dialect, version, prev, name)
			}
			seen[version] = name
		}
	}
}

func TestMigrationsDialectsMirrored(t *testing.T) {
	pg := migrationEntries(t, "pg")
	mysql := migrationEntries(t, "mysql")
	if strings.Join(pg, ";") != strings.Join(mysql, ";") {
		t.Fatalf("pg/mysql 文件清单不镜像:\n pg   = %v\n mysql= %v", pg, mysql)
	}
}

func TestMigrationsFilesNonEmpty(t *testing.T) {
	for _, dialect := range []string{"pg", "mysql"} {
		for _, name := range migrationEntries(t, dialect) {
			raw, err := fs.ReadFile(localiam.MigrationsFS, "migrations/"+dialect+"/"+name)
			if err != nil {
				t.Fatalf("read %s/%s: %v", dialect, name, err)
			}
			if len(strings.TrimSpace(string(raw))) == 0 {
				t.Fatalf("%s/%s: empty migration file", dialect, name)
			}
			if !strings.HasSuffix(string(raw), "\n") {
				t.Fatalf("%s/%s: file must end with newline (truncation guard)", dialect, name)
			}
		}
	}
}
