-- iam 模块：登录失败计数（节流锁定，窗口比较在应用侧完成）
CREATE TABLE iam_login_failures (
  identifier VARCHAR(255) PRIMARY KEY,
  fail_count BIGINT NOT NULL DEFAULT 0,
  last_fail_at TIMESTAMPTZ NOT NULL
);
