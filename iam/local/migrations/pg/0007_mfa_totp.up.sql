-- iam 模块：local TOTP MFA（2026-10 MFA 批次）。密钥落 iam_identities 两列
-- （对齐 Kotlin iam_identities 的 totp_secret/totp_enabled——列形状权威）；
-- 挑战态复用 0004 的 iam_pending_tokens（kind='mfa'），本迁移零新表。
-- totp_secret：Base32 无填充（32 字符）；NULL = 从未 setup，停用时一并清除。
-- 本期不做静态加密：Kotlin P0 的 v1: AES-GCM 密文懒迁移不随本批上移
-- （Go 侧 PhoneCrypto 覆盖面仅 phone 列），边界见 iam/README.md「本期不做」。
ALTER TABLE iam_identities ADD COLUMN totp_secret VARCHAR(64);
ALTER TABLE iam_identities ADD COLUMN totp_enabled BOOLEAN NOT NULL DEFAULT FALSE;
