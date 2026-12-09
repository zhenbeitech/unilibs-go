-- iam 模块：手机号静态加密（2026-10 凭证批次，对齐 Kotlin unilibs-iam 的
-- iam_identities_p1_phone_blind_index / iam_identity_identifiers_p1_phone_blind_index
-- 两 changeSet——等保 P1 E 线「登录键列加密 + 盲索引」）。
-- phone 列密文化（AES-256-GCM，密文 v1: 前缀 = 3+4*ceil((12+32+16)/3)=83 字符，
-- 取列宽 128；无前缀 = 存量明文）+ 盲索引列（HMAC-SHA256 小写 hex 64 字符，
-- pepper 独立于加密主密钥）。密文与 idx 由应用层同语句落库；存量明文行由宿主
-- 在启动 HTTP 前最早调用 local.RunPhoneCryptoBackfill 幂等回填。
-- 等值查询一律走 idx 列，value/phone 列对 phone 行禁 eq。
--
-- Go 方言适配两处（与 Kotlin changeSet 的有意差异）：
-- 1) iam_identities.phone 从无唯一索引（Go 侧 phone 是档案投影非登录键——
--    Kotlin 的 (enterprise_id, phone_number) 唯一约束在 kit 无对应物，重号
--    本就合法），故本表只加列不建唯一索引，不存在「换唯一索引」迁移面；
-- 2) phone 型标识的唯一执法用可空列承载部分唯一语义：(type, value_idx) 上
--    建唯一索引，非 phone 行与未回填行 idx 恒 NULL（NULL 互不冲突）——与
--    Kotlin 的 WHERE type='PHONE' AND value_idx IS NOT NULL 部分索引语义等价，
--    且 pg/mysql 同构（mysql 不支持部分索引）。既有 (type, value) 唯一索引
--    保留：非 phone 行执法不变；phone 行密文随机 IV 不冲突，加密窗口内的
--    明文重号行仍被其拦截（比 Kotlin 的迁移窗口更收窄）。

ALTER TABLE iam_identities MODIFY phone VARCHAR(128) NOT NULL DEFAULT '';
ALTER TABLE iam_identities ADD COLUMN phone_idx VARCHAR(64) NULL;

ALTER TABLE iam_identifiers ADD COLUMN value_idx VARCHAR(64) NULL;
CREATE UNIQUE INDEX uq_iam_identifiers_phone_idx
  ON iam_identifiers (type, value_idx);
