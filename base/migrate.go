package base

import (
	"context"
	"database/sql"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
)

// MigrationSet 是一个域的迁移文件集。FS 根目录下应有两个方言目录：
// migrations/pg/ 与 migrations/mysql/，内含 0001_xxx.up.sql 递增编号的文件。
// 域拥有自己的表，全部落在同一个物理库里，版本记录在宿主指定的迁移记账表
// （UpMigrations 的 table 参数；同一物理库内多个宿主以此隔离各自的版本账）。
type MigrationSet struct {
	Domain string
	FS     fs.FS
}

// UpMigrations 在启动时把所有待应用的迁移按 (域, 版本) 顺序应用。记账表是
// 宿主资产，表名必须显式给定（不提供缺省名——多宿主共用一个物理库时，
// 缺省名会让两套版本账暗中合并）。每个迁移文件在一个事务里执行；MySQL 的
// DDL 会隐式提交（方言限制），失败时靠记账表未记版本来识别半应用状态，
// 修复后重跑即可。
func UpMigrations(ctx context.Context, db *sql.DB, dialect, table string, sets ...MigrationSet) error {
	if dialect != "pg" && dialect != "mysql" {
		return fmt.Errorf("unsupported dialect: %s", dialect)
	}

	if _, err := db.ExecContext(ctx, fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
		domain VARCHAR(64) NOT NULL,
		version BIGINT NOT NULL,
		applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
		PRIMARY KEY (domain, version)
	)`, table)); err != nil {
		return fmt.Errorf("create %s: %w", table, err)
	}

	for _, set := range sets {
		dir, err := fs.Sub(set.FS, "migrations/"+dialect)

		if err != nil {
			return err
		}

		entries, err := fs.Glob(dir, "*.up.sql")

		if err != nil {
			return err
		}

		sort.Strings(entries)

		for _, name := range entries {
			version, err := strconv.ParseInt(strings.SplitN(name, "_", 2)[0], 10, 64)
			if err != nil {
				return fmt.Errorf("migration %s/%s: bad version prefix: %w", set.Domain, name, err)
			}

			// domain/version 均为代码内常量，直接内联以兼容两种占位符风格。
			var applied int
			q := fmt.Sprintf("SELECT COUNT(1) FROM %s WHERE domain = '%s' AND version = %d", table, set.Domain, version)

			if err := db.QueryRowContext(ctx, q).Scan(&applied); err != nil {
				return err
			}

			if applied > 0 {
				continue
			}

			raw, err := fs.ReadFile(dir, name)
			if err != nil {
				return err
			}

			if err := applyMigration(ctx, db, table, set.Domain, version, string(raw)); err != nil {
				return fmt.Errorf("migration %s/%s: %w", set.Domain, name, err)
			}
		}
	}
	return nil
}

func applyMigration(ctx context.Context, db *sql.DB, table, domain string, version int64, script string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	for _, stmt := range SplitSQL(script) {
		if _, err := tx.ExecContext(ctx, stmt); err != nil {
			_ = tx.Rollback()
			return fmt.Errorf("stmt [%.60s...]: %w", strings.Join(strings.Fields(stmt), " "), err)
		}
	}
	ins := fmt.Sprintf("INSERT INTO %s (domain, version) VALUES ('%s', %d)", table, domain, version)
	if _, err := tx.ExecContext(ctx, ins); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// SplitSQL 按行尾分号切分语句。约定：迁移文件不在字符串字面量内
// 出现"行尾分号"，行首为 -- 的注释行随下一条语句一起提交。
func SplitSQL(script string) []string {
	var out []string
	var b strings.Builder
	flush := func() {
		s := strings.TrimSpace(b.String())
		s = strings.TrimSuffix(s, ";")
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, s)
		}
		b.Reset()
	}
	for _, line := range strings.Split(script, "\n") {
		b.WriteString(line)
		b.WriteString("\n")
		if strings.HasSuffix(strings.TrimSpace(line), ";") {
			flush()
		}
	}
	flush()
	return out
}
