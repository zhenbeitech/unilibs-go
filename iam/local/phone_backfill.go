package local

// 手机号存量回填迁移器（2026-10 凭证批次，语义对齐 Kotlin
// IamPhoneCryptoBackfillRunner——等保 P1 §1.3「启动幂等回填」）。
//
// 为什么不能懒迁移：登录键的读取路径是「盲索引等值查询 → 行」，明文存量行
// 没有 *_idx，hash 查不到 = 该用户登录直接 401——懒迁移在登录键上是故障而非
// 延迟；且 phone 型标识行 insert-only（注册/补挂），「下次写入顺带加密」永远
// 不会发生，密文本体也必须与索引同步回填。
//
// 时序不变量（对齐 Kotlin SmartLifecycle 最早相位的意图，Go 侧由宿主纪律
// 承载）：宿 main 在启动 HTTP 服务前**最早**调用本函数——迁移 0006 先行应用
// （旧明文唯一约束的等值执法面已交给盲索引列）、回填先于本进程一切运行期
// phone 写入与查询，登录键回填期间的瞬态 401 不暴露给 HTTP 流量。残余风险
// 仅剩跨进程（回填秒级窗口内另一进程恰写同 phone），由条件更新与自愈兜底。
//
// 幂等与并发：只扫 *_idx IS NULL 行；回写带 AND *_idx IS NULL 条件，影响
// 行数 0 = 已被别的副本处理，跳过；重放/中途崩溃重跑零二次伤害。
//
// 失败语义：批选失败（如 0006 未应用、列缺失）整轮结束返回错误（Kotlin 侧
// 为 ERROR 留痕后下次启动重试——Go 无容器生命周期，错误如实返回，宿主记日志
// 后继续启动即等价「下次重试」）；行失败按表分口径：iam_identities 行失败
// 汇总（id 样例，不含任何手机号原文）后结束本轮——账号行不是可丢弃的脏数据，
// 不自动删行；iam_identifiers 的 phone 行撞 (type, value_idx) 唯一索引时
// 不静默吞——删除同键中 created_at 较晚的败者行（保留先到者；Kotlin 以
// 单调 bigint id 取最小承载「先到先得」，Go 主键为随机 UUID 无时序，改以
// created_at 承载），自愈计数入结果。

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"

	api "code.zhenbei.tech/unilibs/iam/api"
)

// phoneCryptoBackfillBatch 是单批扫描上限（对齐 Kotlin BATCH_SIZE=500：
// 设计 §1.3 单表万级内，批 500 秒级完成）。
const phoneCryptoBackfillBatch = 500

// PhoneCryptoBackfillResult 是一轮回填的进度汇总（不含任何手机号原文）。
type PhoneCryptoBackfillResult struct {
	// IdentityRowsMigrated：iam_identities 明文行 → 密文 + phone_idx 的行数
	//（条件更新兜并发，他副本已处理的行不计）。
	IdentityRowsMigrated int64
	// IdentifierRowsMigrated：iam_identifiers(type=phone) 明文行 → 密文 +
	// value_idx 的行数。
	IdentifierRowsMigrated int64
	// DuplicateRowsResolved：撞盲索引唯一索引时自愈删除的败者行数。
	DuplicateRowsResolved int64
}

// RunPhoneCryptoBackfill 把存量明文手机号回填为密文 + 盲索引（幂等 RunOnce，
// 宿主 main 在启动 HTTP 服务前最早调用；批内条件更新兜跨进程并发）。
// 只处理 iam_identities.phone 与 iam_identifiers(type=phone).value——对齐
// Kotlin 双表范围；iam_identities 无 phone 唯一索引（Go 侧 phone 是档案
// 投影非登录键，重号本就合法），该表不存在撞索引分支。
func RunPhoneCryptoBackfill(ctx context.Context, db *gorm.DB, pc *PhoneCrypto) (*PhoneCryptoBackfillResult, error) {
	if db == nil || pc == nil {
		return nil, api.ErrBadRequest
	}
	res := &PhoneCryptoBackfillResult{}
	identErr := backfillIdentityPhones(ctx, db, pc, res)
	identErr2 := backfillPhoneIdentifiers(ctx, db, pc, res)
	return res, errors.Join(identErr, identErr2)
}

// backfillIdentityPhones：iam_identities.phone 明文存量行 → 密文 + phone_idx。
// 空号行（phone 为空串）在扫描条件中直接排除；带 v<数字>: 前缀但缺 idx 的
// 异常行按解密后值补算 idx，不重加密。
func backfillIdentityPhones(ctx context.Context, db *gorm.DB, pc *PhoneCrypto, res *PhoneCryptoBackfillResult) error {
	const table = "iam_identities"
	skipped := map[string]bool{}
	var migrated int64
	var failures []string
	for {
		var batch []struct {
			ID    string
			Phone string
		}
		q := db.WithContext(ctx).Table(table).Select("id", "phone").
			Where("phone <> '' AND phone_idx IS NULL").
			Limit(phoneCryptoBackfillBatch)
		if len(skipped) > 0 {
			q = q.Where("id NOT IN ?", keysOf(skipped))
		}
		if err := q.Scan(&batch).Error; err != nil {
			// 列缺失（0006 未应用）等 SQL 异常：整轮结束返回错误（下次重试）。
			return fmt.Errorf("iam: 手机号加密回填 %s 批选失败（列缺失 = 迁移 0006 未应用？）: %w", table, err)
		}
		if len(batch) == 0 {
			break
		}
		failed := false
		for _, row := range batch {
			if isBlankValue(row.Phone) {
				// 空白号行无索引可算，若不排除会无限重选——跳过并排除出本轮。
				skipped[row.ID] = true
				continue
			}
			upd := map[string]any{}
			if isVersionedCiphertext(row.Phone) {
				plain, err := pc.Decrypt(row.Phone)
				if err != nil {
					failures = append(failures, row.ID)
					failed = true
					break
				}
				idx, err := pc.Index(plain)
				if err != nil {
					failures = append(failures, row.ID)
					failed = true
					break
				}
				upd["phone_idx"] = idx
			} else {
				ct, err := pc.Encrypt(row.Phone)
				if err != nil {
					failures = append(failures, row.ID)
					failed = true
					break
				}
				idx, err := pc.Index(row.Phone)
				if err != nil {
					failures = append(failures, row.ID)
					failed = true
					break
				}
				upd["phone"], upd["phone_idx"] = ct, idx
			}
			// 条件更新兜并发：RowsAffected 0 = 已被别的副本处理，跳过。
			r := db.WithContext(ctx).Table(table).
				Where("id = ? AND phone_idx IS NULL", row.ID).Updates(upd)
			if r.Error != nil {
				failures = append(failures, row.ID)
				failed = true
				break
			}
			migrated += r.RowsAffected
		}
		if failed {
			return fmt.Errorf("iam: 手机号加密回填 %s 失败 %d 行，样例 id=%v（本行保持 phone_idx IS NULL，下次启动重试直至处置；不自动删账号行）",
				table, len(failures), sampleIDs(failures))
		}
		if len(batch) < phoneCryptoBackfillBatch {
			break
		}
	}
	res.IdentityRowsMigrated = migrated
	return nil
}

// backfillPhoneIdentifiers：iam_identifiers(type=phone) 明文存量行 → 密文 +
// value_idx（含撞唯一索引删败者行自愈）。
func backfillPhoneIdentifiers(ctx context.Context, db *gorm.DB, pc *PhoneCrypto, res *PhoneCryptoBackfillResult) error {
	const table = "iam_identifiers"
	skipped := map[string]bool{}
	var migrated int64
	var failures []string
	for {
		var batch []struct {
			ID    string
			Value string
		}
		q := db.WithContext(ctx).Table(table).Select("id", "value").
			Where("type = ? AND value_idx IS NULL", api.IdentifierTypePhone).
			Limit(phoneCryptoBackfillBatch)
		if len(skipped) > 0 {
			q = q.Where("id NOT IN ?", keysOf(skipped))
		}
		if err := q.Scan(&batch).Error; err != nil {
			return fmt.Errorf("iam: 手机号加密回填 %s(phone) 批选失败（列缺失 = 迁移 0006 未应用？）: %w", table, err)
		}
		if len(batch) == 0 {
			break
		}
		failed := false
		for _, row := range batch {
			if isBlankValue(row.Value) {
				skipped[row.ID] = true
				continue
			}
			// 版本化异常行按解密后值补算 idx（不重加密）；明文行直接哈希。
			idxSource := row.Value
			if isVersionedCiphertext(row.Value) {
				plain, err := pc.Decrypt(row.Value)
				if err != nil {
					failures = append(failures, row.ID)
					failed = true
					break
				}
				idxSource = plain
			}
			idx, err := pc.Index(idxSource)
			if err != nil {
				failures = append(failures, row.ID)
				failed = true
				break
			}
			upd := map[string]any{"value_idx": idx}
			if !isVersionedCiphertext(row.Value) {
				ct, err := pc.Encrypt(row.Value)
				if err != nil {
					failures = append(failures, row.ID)
					failed = true
					break
				}
				upd["value"] = ct
			}
			r := db.WithContext(ctx).Table(table).
				Where("id = ? AND value_idx IS NULL", row.ID).Updates(upd)
			if r.Error != nil {
				// 撞 (type, value_idx) 唯一索引：脏数据自愈（删败者行）。
				if handled, herr := resolvePhoneIndexConflict(ctx, db, row.ID, idx); herr == nil && handled {
					res.DuplicateRowsResolved++
					continue
				}
				failures = append(failures, row.ID)
				failed = true
				break
			}
			migrated += r.RowsAffected
		}
		if failed {
			return fmt.Errorf("iam: 手机号加密回填 %s(phone) 失败 %d 行，样例 id=%v（下次启动重试直至处置）",
				table, len(failures), sampleIDs(failures))
		}
		if len(batch) < phoneCryptoBackfillBatch {
			break
		}
	}
	res.IdentifierRowsMigrated = migrated
	return nil
}

// resolvePhoneIndexConflict 是 phone 行回写撞 (type, value_idx) 唯一索引的
// 脏数据自愈：找到已持有同 (phone, value_idx) 的他行（当前行 update 失败，
// value_idx 仍空，持锁方必是他行），删除 created_at 较晚的败者行（保留先到
// 者——「先到先得」口径；并列时按 id 字典序取大者为败者，保证确定性）。
// 当前行即败者时删当前行；他行为败者时删他行，当前行 value_idx 仍空、下批
// 重选自然重试。返回 true = 冲突已处置；自愈过程自身异常按 false + err 交回
// 通用失败路径。失败/自愈信息只含 id，不带任何标识原文。
func resolvePhoneIndexConflict(ctx context.Context, db *gorm.DB, currentID, idx string) (bool, error) {
	var holder struct {
		ID        string
		CreatedAt time.Time
	}
	err := db.WithContext(ctx).Table("iam_identifiers").Select("id", "created_at").
		Where("type = ? AND value_idx = ? AND id <> ?", api.IdentifierTypePhone, idx, currentID).
		Limit(1).Scan(&holder).Error
	if err != nil {
		return false, err
	}
	if holder.ID == "" {
		return false, nil // 无持锁他行：非唯一索引冲突，交回通用失败路径
	}
	var currentCreated time.Time
	if err := db.WithContext(ctx).Table("iam_identifiers").Select("created_at").
		Where("id = ?", currentID).Scan(&currentCreated).Error; err != nil {
		return false, err
	}
	loser, _ := pickLoser(currentID, currentCreated, holder.ID, holder.CreatedAt)
	if err := db.WithContext(ctx).Table("iam_identifiers").
		Where("id = ?", loser).Delete(nil).Error; err != nil {
		return false, err
	}
	return true, nil
}

// pickLoser 选败者行：created_at 较晚者败（先到先得）；并列时 id 字典序
// 较大者败（确定性，对齐 Kotlin「保留最小 id」的形式）。
func pickLoser(idA string, atA time.Time, idB string, atB time.Time) (loser, winner string) {
	if atA.Equal(atB) {
		if idA > idB {
			return idA, idB
		}
		return idB, idA
	}
	if atA.After(atB) {
		return idA, idB
	}
	return idB, idA
}

func keysOf(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// sampleIDs 取失败样例（对齐 Kotlin SAMPLE_ID_LIMIT=5：汇总日志只带样例 id）。
func sampleIDs(ids []string) []string {
	if len(ids) > 5 {
		return ids[:5]
	}
	return ids
}

// isBlankValue 与 Kotlin isBlank 同形：空/全空白视为无索引可算。
func isBlankValue(s string) bool {
	for _, r := range s {
		if r != ' ' && r != '\t' && r != '\n' && r != '\r' {
			return false
		}
	}
	return true
}
