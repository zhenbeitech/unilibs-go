package local

import "embed"

// MigrationsFS 内嵌默认 GORM store 的建表 SQL（pg / mysql 双方言，仅含 .up）。
// 宿主把它包进自家迁移运行器即可：
//
//	base.UpMigrations(ctx, sqlDB, dialect, "<宿主记账表>",
//	    base.MigrationSet{Domain: "iam", FS: localiam.MigrationsFS})
//
//go:embed migrations
var MigrationsFS embed.FS
