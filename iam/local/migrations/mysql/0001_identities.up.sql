-- iam 模块：身份与凭证（默认 GORM store；宿主自备存储时无需本文件）
CREATE TABLE iam_identities (
  id VARCHAR(36) PRIMARY KEY,
  identifier VARCHAR(255) NOT NULL,
  display_name VARCHAR(255) NOT NULL DEFAULT '',
  email VARCHAR(255) NOT NULL DEFAULT '',
  phone VARCHAR(32) NOT NULL DEFAULT '',
  avatar VARCHAR(512) NOT NULL DEFAULT '',
  status VARCHAR(36) NOT NULL DEFAULT 'normal',
  password_hash VARCHAR(255) NOT NULL DEFAULT '',
  attributes JSON,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX uq_iam_identities_identifier ON iam_identities (identifier);
