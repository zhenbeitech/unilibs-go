-- iam 模块：会话与角色授权
CREATE TABLE iam_sessions (
  id VARCHAR(64) PRIMARY KEY,
  identity_id VARCHAR(36) NOT NULL,
  permission_codes JSONB,
  created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
  expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_iam_sessions_identity_id ON iam_sessions (identity_id);
CREATE INDEX idx_iam_sessions_expires_at ON iam_sessions (expires_at);

CREATE TABLE iam_role_assignments (
  identity_id VARCHAR(36) NOT NULL,
  role_name VARCHAR(64) NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
  PRIMARY KEY (identity_id, role_name)
);
