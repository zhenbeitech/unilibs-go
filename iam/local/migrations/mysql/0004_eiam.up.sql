-- iam 模块：EIAM 扩展域（租户/成员/标识/组织/数据范围/机器身份；DESIGN-EIAM §3）
-- 既有表扩展：ALTER ADD COLUMN，缺省值保证旧行为零感知（空串 = 旧行为）。
ALTER TABLE iam_identities ADD COLUMN backend_tier VARCHAR(16) NOT NULL DEFAULT '';
ALTER TABLE iam_identities ADD COLUMN principal_type VARCHAR(16) NOT NULL DEFAULT 'user';
ALTER TABLE iam_sessions ADD COLUMN backend_tier VARCHAR(16) NOT NULL DEFAULT '';
ALTER TABLE iam_sessions ADD COLUMN tenant_code VARCHAR(64) NOT NULL DEFAULT '';
ALTER TABLE iam_sessions ADD COLUMN data_scope VARCHAR(16) NOT NULL DEFAULT '';
ALTER TABLE iam_sessions ADD COLUMN principal_type VARCHAR(16) NOT NULL DEFAULT '';

-- 租户注册表（kit 的最小租户模型，企业本体留给业务侧）
CREATE TABLE iam_tenants (
  code VARCHAR(64) PRIMARY KEY,
  name VARCHAR(255) NOT NULL DEFAULT '',
  status VARCHAR(16) NOT NULL DEFAULT 'enabled',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);

-- 成员关系（身份 × 租户；多企业身份 = 同 identity 多行，业务数据永不跨租户合并）
CREATE TABLE iam_members (
  id VARCHAR(36) PRIMARY KEY,
  identity_id VARCHAR(36) NOT NULL,
  tenant_code VARCHAR(64) NOT NULL,
  member_type VARCHAR(16) NOT NULL DEFAULT 'standard',
  status VARCHAR(16) NOT NULL DEFAULT 'active',
  is_primary TINYINT(1) NOT NULL DEFAULT 0,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX uq_iam_members_identity_tenant ON iam_members (identity_id, tenant_code);
CREATE INDEX idx_iam_members_tenant ON iam_members (tenant_code, status);

-- 多标识（(type, value) 唯一；主标识列联动见 DESIGN-EIAM §4.3，模型随多标识批次）
CREATE TABLE iam_identifiers (
  id VARCHAR(36) PRIMARY KEY,
  identity_id VARCHAR(36) NOT NULL,
  type VARCHAR(64) NOT NULL,
  value VARCHAR(255) NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX uq_iam_identifiers_type_value ON iam_identifiers (type, value);
CREATE INDEX idx_iam_identifiers_identity ON iam_identifiers (identity_id);

-- 组织架构（单表邻接树，恒属单一租户；模型随组织批次）
CREATE TABLE iam_orgs (
  id VARCHAR(36) PRIMARY KEY,
  tenant_code VARCHAR(64) NOT NULL,
  parent_id VARCHAR(36) NOT NULL DEFAULT '',
  name VARCHAR(255) NOT NULL,
  code VARCHAR(64) NOT NULL DEFAULT '',
  sort_order INT NOT NULL DEFAULT 0,
  status VARCHAR(16) NOT NULL DEFAULT 'active',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);
CREATE INDEX idx_iam_orgs_tenant ON iam_orgs (tenant_code);
CREATE INDEX idx_iam_orgs_parent ON iam_orgs (parent_id);

CREATE TABLE iam_org_members (
  org_id VARCHAR(36) NOT NULL,
  identity_id VARCHAR(36) NOT NULL,
  active TINYINT(1) NOT NULL DEFAULT 1,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (org_id, identity_id)
);
CREATE INDEX idx_iam_org_members_identity ON iam_org_members (identity_id);

-- 角色 → 数据范围（挂角色的补充属性，角色定义仍在 PermissionRegistry）
CREATE TABLE iam_role_scopes (
  role_name VARCHAR(64) PRIMARY KEY,
  data_scope VARCHAR(16) NOT NULL DEFAULT 'all',
  scope_value JSON,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);

-- 机器身份（service-account：client_id + secret 摘要；随机器身份批次）
CREATE TABLE iam_machines (
  id VARCHAR(36) PRIMARY KEY,
  client_id VARCHAR(128) NOT NULL,
  secret_hash VARCHAR(255) NOT NULL,
  display_name VARCHAR(255) NOT NULL DEFAULT '',
  status VARCHAR(16) NOT NULL DEFAULT 'active',
  tier VARCHAR(16) NOT NULL DEFAULT '',
  attributes JSON,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX uq_iam_machines_client ON iam_machines (client_id);

-- Agent 身份登记（AIC 五态状态机；随 Agent 批次）
CREATE TABLE iam_agent_identities (
  id VARCHAR(36) PRIMARY KEY,
  machine_id VARCHAR(36) NOT NULL,
  aic VARCHAR(64) NOT NULL,
  aic_type VARCHAR(16) NOT NULL DEFAULT 'entity',
  aic_status VARCHAR(16) NOT NULL DEFAULT 'registered',
  ontology_aic VARCHAR(64) NOT NULL DEFAULT '',
  aic_issuer VARCHAR(128) NOT NULL DEFAULT '',
  source VARCHAR(16) NOT NULL DEFAULT 'manual',
  registered_at DATETIME NULL,
  revoked_at DATETIME NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX uq_iam_agent_aic ON iam_agent_identities (aic);
CREATE INDEX idx_iam_agent_machine ON iam_agent_identities (machine_id);

-- 挑战态一次性中间凭证（selection_token/mfa_token；消费即焚，过期判定在应用侧）
CREATE TABLE iam_pending_tokens (
  token VARCHAR(64) PRIMARY KEY,
  kind VARCHAR(32) NOT NULL,
  payload JSON,
  expires_at DATETIME NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_iam_pending_expires ON iam_pending_tokens (expires_at);
