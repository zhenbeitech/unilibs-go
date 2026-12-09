-- iam 模块：审计与 PII 揭示留痕（2026-10 审计批次；表形对齐 Kotlin unilibs-iam
-- 的 iam_audit_logs / iam_pii_reveal_logs——方言适配两处：Go 侧主键用数据库
-- 自增 bigint（对齐 Kotlin 的 bigint 雪花到达序）+ uuid 寻址键；租户锚是 code
-- （Kotlin 宿主的本地 enterprise_id 列不进 kit，tenant_uuid/tenant_code 双列投影保真）。
-- 两表均 append-only：无 UPDATE 面无 updated_at 列。

-- L0 AuditSink 本地落库（append-only；字段原样落库不改写——occurred_at 是
-- 事件自带时刻非入库时钟；不落敏感原文）
CREATE TABLE iam_audit_logs (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  uuid VARCHAR(36) NOT NULL,
  principal_ref VARCHAR(128) NOT NULL,
  tenant_uuid VARCHAR(64) NOT NULL DEFAULT '',
  tenant_code VARCHAR(64) NOT NULL DEFAULT '',
  action VARCHAR(128) NOT NULL,
  target_ref VARCHAR(128) NOT NULL DEFAULT '',
  occurred_at DATETIME NOT NULL,
  detail VARCHAR(1024) NOT NULL DEFAULT '',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX uq_iam_audit_logs_uuid ON iam_audit_logs (uuid);
-- 回放/检索序：写入到达序（id 单调）；倒序检索由 btree 反向扫描承担。
CREATE INDEX idx_iam_audit_logs_principal ON iam_audit_logs (principal_ref, id);
CREATE INDEX idx_iam_audit_logs_tenant ON iam_audit_logs (tenant_code, id);

-- PII 全号查看留痕（append-only；不记被查看的原文值——只记谁/何时/看了谁
-- 的什么/经哪个端点；拒绝访问不写留痕，status 成功行恒 200）
CREATE TABLE iam_pii_reveal_logs (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  uuid VARCHAR(36) NOT NULL,
  tenant_code VARCHAR(64) NOT NULL DEFAULT '',
  identity_id VARCHAR(64) NOT NULL DEFAULT '',
  subject_type VARCHAR(32) NOT NULL,
  subject_uuid VARCHAR(64) NOT NULL DEFAULT '',
  field VARCHAR(64) NOT NULL,
  http_method VARCHAR(8) NOT NULL,
  path VARCHAR(512) NOT NULL,
  status INT NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX uq_iam_pii_reveal_logs_uuid ON iam_pii_reveal_logs (uuid);
CREATE INDEX idx_iam_pii_reveal_logs_tenant ON iam_pii_reveal_logs (tenant_code, id);
