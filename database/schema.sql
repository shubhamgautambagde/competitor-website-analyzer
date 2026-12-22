-- Competitor Website Analyzer — MySQL 8 / InnoDB / utf8mb4 production schema.
-- All timestamps are UTC DATETIME. Snapshots store fetched public-page
-- metadata only; no traffic/backlink estimates (licensed API not connected).
SET NAMES utf8mb4;
CREATE TABLE IF NOT EXISTS settings (k VARCHAR(80) PRIMARY KEY, v TEXT NOT NULL) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS users (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, name VARCHAR(120) NOT NULL,
  email VARCHAR(190) NOT NULL UNIQUE, password_hash VARCHAR(255) NOT NULL,
  role ENUM('admin','user') NOT NULL DEFAULT 'user',
  is_active TINYINT(1) NOT NULL DEFAULT 1, created_at DATETIME NOT NULL) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS projects (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, owner_id BIGINT UNSIGNED NOT NULL,
  name VARCHAR(160) NOT NULL, description TEXT,
  status ENUM('active','archived') NOT NULL DEFAULT 'active',
  auto_reanalyze_days INT NOT NULL DEFAULT 0,
  created_at DATETIME NOT NULL, updated_at DATETIME NOT NULL,
  INDEX idx_projects_owner (owner_id, status),
  FOREIGN KEY (owner_id) REFERENCES users(id) ON DELETE CASCADE) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS target_sites (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, project_id BIGINT UNSIGNED NOT NULL,
  label VARCHAR(120) NOT NULL, url VARCHAR(2048) NOT NULL, host VARCHAR(253) NOT NULL,
  is_own TINYINT(1) NOT NULL DEFAULT 0, notes VARCHAR(300) DEFAULT '',
  created_at DATETIME NOT NULL,
  UNIQUE KEY uq_site_url (project_id, url(500)),
  INDEX idx_sites_project (project_id, is_own),
  FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS analysis_runs (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, project_id BIGINT UNSIGNED NOT NULL,
  owner_id BIGINT UNSIGNED NULL,
  status ENUM('running','completed','partial','failed') NOT NULL DEFAULT 'running',
  detail VARCHAR(500) DEFAULT '', started_at DATETIME NOT NULL, finished_at DATETIME NULL,
  INDEX idx_runs_project (project_id, started_at),
  FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS page_snapshots (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, run_id BIGINT UNSIGNED NULL,
  site_id BIGINT UNSIGNED NOT NULL, project_id BIGINT UNSIGNED NOT NULL,
  source ENUM('live','sample') NOT NULL DEFAULT 'live',
  url_final VARCHAR(2048) DEFAULT '', http_status INT NOT NULL DEFAULT 0,
  ok TINYINT(1) NOT NULL DEFAULT 0, error VARCHAR(500) DEFAULT '',
  title VARCHAR(500) DEFAULT '', meta_description VARCHAR(1000) DEFAULT '',
  meta_keywords VARCHAR(500) DEFAULT '', canonical VARCHAR(500) DEFAULT '',
  lang VARCHAR(20) DEFAULT '', word_count INT NOT NULL DEFAULT 0,
  h1_count INT NOT NULL DEFAULT 0, h2_count INT NOT NULL DEFAULT 0, h3_count INT NOT NULL DEFAULT 0,
  headings_json JSON, internal_links INT NOT NULL DEFAULT 0, external_links INT NOT NULL DEFAULT 0,
  images_total INT NOT NULL DEFAULT 0, images_alt INT NOT NULL DEFAULT 0,
  scripts INT NOT NULL DEFAULT 0, stylesheets INT NOT NULL DEFAULT 0,
  schema_types_json JSON, tech_hints_json JSON, headers_json JSON,
  content_hash CHAR(64) DEFAULT '', fetch_ms INT NOT NULL DEFAULT 0,
  bytes BIGINT NOT NULL DEFAULT 0, score INT NOT NULL DEFAULT 0,
  score_json JSON, findings_json JSON, created_at DATETIME NOT NULL,
  INDEX idx_snap_site (site_id, created_at), INDEX idx_snap_project (project_id, created_at),
  FOREIGN KEY (site_id) REFERENCES target_sites(id) ON DELETE CASCADE,
  FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS site_keywords (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, site_id BIGINT UNSIGNED NOT NULL,
  project_id BIGINT UNSIGNED NOT NULL, keyword VARCHAR(190) NOT NULL,
  volume_note VARCHAR(60) DEFAULT '', position_note VARCHAR(60) DEFAULT '',
  source ENUM('manual','csv','sample') NOT NULL DEFAULT 'manual',
  created_at DATETIME NOT NULL,
  UNIQUE KEY uq_site_keyword (site_id, keyword),
  INDEX idx_kw_project (project_id, keyword),
  FOREIGN KEY (site_id) REFERENCES target_sites(id) ON DELETE CASCADE,
  FOREIGN KEY (project_id) REFERENCES projects(id) ON DELETE CASCADE) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS audit_logs (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, actor VARCHAR(190) DEFAULT '',
  action VARCHAR(80) NOT NULL, detail VARCHAR(500) DEFAULT '', created_at DATETIME NOT NULL) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS rate_limits (
  id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY, bucket VARCHAR(40) NOT NULL,
  ip_hash CHAR(64) NOT NULL, created_at DATETIME NOT NULL,
  INDEX idx_rate (bucket, ip_hash, created_at)) ENGINE=InnoDB;
