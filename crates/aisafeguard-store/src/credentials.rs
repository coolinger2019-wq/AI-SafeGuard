//! 蜜罐凭证库（0.5.10 H200）：独立 SQLite 文件（`<data_dir>/honeypot/credentials.db`）。
//!
//! 与主事件库分离的红线依据：凭证库文件权限单独压 0600（Unix），不随主库走；
//! 口令只存 argon2id PHC 哈希（含随机盐，不可逆），明文在蜜罐会话内即丢弃。
//! 本库不进 GUI 事件流，也不出原始记录——展示层需要的凭证信息走 events 表的
//! credential_observed 行（只有用户名，无哈希）；对外只经 /api/status 暴露
//! 聚合画像（T3：30 天窗口的来源/用户名计数，无哈希、无口令）。
//!
//! 查询口径：喷洒比对按 `lower(username)`（Windows 用户名不区分大小写）；
//! 跨协议撞库按同一 (remote_ip, pass_hash) 的去重协议数。

use std::path::Path;
use std::sync::Mutex;

use aisafeguard_core::error::{Error, Result};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};

/// 凭据观测画像（T3 可观测 MVP）：窗口内的只读聚合，不参与封禁/建议链路。
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct CredentialProfile {
    /// 窗口内观测总数
    pub total: i64,
    /// 窗口内来源 IP 数
    pub source_ips: i64,
    /// 窗口内去重用户名数（lower 归一）
    pub distinct_users: i64,
    /// 来源画像（按 attempts 降序取 top N）
    pub top_sources: Vec<CredentialSource>,
    /// 用户名复用画像（按 source_ips 降序、attempts 降序取 top N）
    pub top_usernames: Vec<CredentialUsername>,
}

/// 单个来源 IP 的观测画像。
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct CredentialSource {
    pub remote_ip: String,
    /// 窗口内尝试次数
    pub attempts: i64,
    /// 窗口内试过的去重用户名数（lower 归一）
    pub distinct_users: i64,
    /// 窗口内最近一次观测时间
    pub last_ts: i64,
}

/// 单个用户名（lower 归一）的复用画像：被多少来源 IP 试过。
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct CredentialUsername {
    /// 展示为小写（lower 归一）
    pub username: String,
    /// 窗口内被尝试总次数
    pub attempts: i64,
    /// 窗口内尝试过该用户名的去重来源 IP 数
    pub source_ips: i64,
}

/// 一条凭证观察的展示形态（H310 AI 上下文用）：刻意不含哈希。
pub struct CredObservation {
    pub ts: i64,
    pub remote_ip: String,
    pub username: String,
    pub has_password: bool,
}

/// 一条待入库的凭证记录（字段并列比逐位传参直白，也避开 8 参上限）。
pub struct CredentialRecord<'a> {
    pub ts: i64,
    pub remote_ip: &'a str,
    pub remote_port: u16,
    pub listener: &'a str,
    /// 协议 kind（ssh | telnet | http | mysql | redis）
    pub protocol: &'a str,
    pub username: &'a str,
    /// argon2id PHC 串；空串 = 协议拿不到口令（如 MySQL）
    pub pass_hash: &'a str,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    remote_ip TEXT NOT NULL,
    remote_port INTEGER NOT NULL DEFAULT 0,
    listener TEXT NOT NULL DEFAULT '',
    protocol TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL,
    pass_hash TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_credentials_ip_ts ON credentials(remote_ip, ts);
CREATE INDEX IF NOT EXISTS idx_credentials_user ON credentials(username);
";

pub struct CredentialStore {
    conn: Mutex<Connection>,
}

impl CredentialStore {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| Error::Store(format!("创建凭证库目录失败: {e}")))?;
        }
        let conn = Connection::open(path).map_err(|e| Error::Store(e.to_string()))?;
        // 红线：凭证库文件权限 0600（Unix）。不用 WAL——WAL 伴生文件让权限
        // 面变大；本库只有单写者且写入频率低，回滚日志模式足够。
        #[cfg(unix)]
        {
            // 红线：权限收紧失败 = fail-fast（静默 0644 落盘不可接受）
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| Error::Store(format!("凭证库 chmod 0600 失败: {e}")))?;
        }
        conn.execute_batch(SCHEMA)
            .map_err(|e| Error::Store(e.to_string()))?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn lock(&self) -> Result<MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| Error::Store("凭证库锁中毒".into()))
    }

    /// 追加一条凭证记录。
    pub fn insert(&self, r: CredentialRecord<'_>) -> Result<()> {
        let conn = self.lock()?;
        conn.execute(
            "INSERT INTO credentials (ts, remote_ip, remote_port, listener, protocol, username, pass_hash)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![r.ts, r.remote_ip, r.remote_port as i64, r.listener, r.protocol, r.username, r.pass_hash],
        )
        .map_err(|e| Error::Store(e.to_string()))?;
        Ok(())
    }

    /// 某来源在窗口内试过的去重用户名集合（小写归一，供本地账号交集比对）。
    pub fn usernames_by_ip(&self, ip: &str, since: i64) -> Result<Vec<String>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare("SELECT DISTINCT lower(username) FROM credentials WHERE remote_ip = ?1 AND ts >= ?2")
            .map_err(|e| Error::Store(e.to_string()))?;
        let rows = stmt
            .query_map(params![ip, since], |r| r.get::<_, String>(0))
            .map_err(|e| Error::Store(e.to_string()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| Error::Store(e.to_string()))?;
        Ok(rows)
    }

    /// 同一 (ip, 哈希) 在窗口内出现的去重协议数（跨协议撞库聚合依据）。
    pub fn hash_protocol_count(&self, ip: &str, pass_hash: &str, since: i64) -> Result<i64> {
        let conn = self.lock()?;
        let n: i64 = conn
            .query_row(
                "SELECT COUNT(DISTINCT protocol) FROM credentials
                 WHERE remote_ip = ?1 AND pass_hash = ?2 AND ts >= ?3",
                params![ip, pass_hash, since],
                |r| r.get(0),
            )
            .map_err(|e| Error::Store(e.to_string()))?;
        Ok(n)
    }

    /// 窗口内已保存的哈希串（跨协议比对时避免进程重启后哈希集合丢失）。
    pub fn hashes_by_ip(&self, ip: &str, since: i64) -> Result<Vec<String>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare("SELECT DISTINCT pass_hash FROM credentials WHERE remote_ip = ?1 AND ts >= ?2 AND pass_hash != ''")
            .map_err(|e| Error::Store(e.to_string()))?;
        let rows = stmt
            .query_map(params![ip, since], |r| r.get::<_, String>(0))
            .map_err(|e| Error::Store(e.to_string()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| Error::Store(e.to_string()))?;
        Ok(rows)
    }

    /// 窗口内最近的凭证观察（H310：供 AI 慢路径上下文）。只返回用户名与
    /// 「是否有口令」布尔——pass_hash 刻意不出参（不进 API/提示词/日志）。
    /// F200 凭证维度本地复验：本节点近期是否观测过某用户名的凭证投递。
    pub fn username_seen(&self, username: &str, since: i64) -> Result<bool> {
        let conn = self.lock()?;
        let hit: i64 = conn
            .query_row(
                // 口径对齐 usernames_by_ip：用户名不区分大小写（"Admin" vs "admin"）
                "SELECT EXISTS(SELECT 1 FROM credentials WHERE lower(username) = lower(?1) AND ts >= ?2)",
                rusqlite::params![username, since],
                |r| r.get(0),
            )
            .map_err(|e| Error::Store(e.to_string()))?;
        Ok(hit != 0)
    }

    pub fn recent(&self, since: i64, limit: u32) -> Result<Vec<CredObservation>> {
        let conn = self.lock()?;
        let mut stmt = conn
            .prepare(
                "SELECT ts, remote_ip, username, pass_hash != '' FROM credentials
                 WHERE ts >= ?1 ORDER BY id DESC LIMIT ?2",
            )
            .map_err(|e| Error::Store(e.to_string()))?;
        let rows = stmt
            .query_map(params![since, limit], |r| {
                Ok(CredObservation {
                    ts: r.get(0)?,
                    remote_ip: r.get(1)?,
                    username: r.get(2)?,
                    has_password: r.get::<_, i64>(3)? != 0,
                })
            })
            .map_err(|e| Error::Store(e.to_string()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| Error::Store(e.to_string()))?;
        Ok(rows)
    }

    /// 按保留期清理（与 events 同一 keep_days 口径）。
    pub fn prune(&self, keep_days: u32) -> Result<usize> {
        let cutoff = aisafeguard_core::now_ts() - (keep_days as i64) * 86400;
        let conn = self.lock()?;
        conn.execute("DELETE FROM credentials WHERE ts < ?1", params![cutoff])
            .map_err(|e| Error::Store(e.to_string()))?;
        Ok(conn.changes() as usize)
    }

    pub fn count(&self) -> Result<i64> {
        let conn = self.lock()?;
        let n: i64 = conn
            .query_row("SELECT COUNT(*) FROM credentials", [], |r| r.get(0))
            .map_err(|e| Error::Store(e.to_string()))?;
        Ok(n)
    }

    /// 凭据观测画像（T3）：窗口内按来源 IP / 用户名聚合 top N，纯只读。
    /// 窗口语义与既有查询一致：`ts >= since`（含窗口起点）。空库返回全 0/空 vec。
    pub fn profile(&self, since: i64, top: u32) -> Result<CredentialProfile> {
        let conn = self.lock()?;
        let (total, source_ips, distinct_users) = conn
            .query_row(
                "SELECT COUNT(*), COUNT(DISTINCT remote_ip), COUNT(DISTINCT lower(username))
                 FROM credentials WHERE ts >= ?1",
                params![since],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(|e| Error::Store(e.to_string()))?;
        let mut stmt = conn
            .prepare(
                // remote_ip 兜底排序只为结果确定（同 attempts 时不受插入顺序影响）
                "SELECT remote_ip, COUNT(*) AS attempts,
                        COUNT(DISTINCT lower(username)) AS users, MAX(ts) AS last_ts
                 FROM credentials WHERE ts >= ?1
                 GROUP BY remote_ip
                 ORDER BY attempts DESC, remote_ip ASC
                 LIMIT ?2",
            )
            .map_err(|e| Error::Store(e.to_string()))?;
        let top_sources = stmt
            .query_map(params![since, top as i64], |r| {
                Ok(CredentialSource {
                    remote_ip: r.get(0)?,
                    attempts: r.get(1)?,
                    distinct_users: r.get(2)?,
                    last_ts: r.get(3)?,
                })
            })
            .map_err(|e| Error::Store(e.to_string()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| Error::Store(e.to_string()))?;
        drop(stmt);
        let mut stmt = conn
            .prepare(
                // 复用广度优先（多少来源试过同一用户名），再按总次数，username 兜底定序
                "SELECT lower(username) AS username, COUNT(*) AS attempts,
                        COUNT(DISTINCT remote_ip) AS ips
                 FROM credentials WHERE ts >= ?1
                 GROUP BY lower(username)
                 ORDER BY ips DESC, attempts DESC, username ASC
                 LIMIT ?2",
            )
            .map_err(|e| Error::Store(e.to_string()))?;
        let top_usernames = stmt
            .query_map(params![since, top as i64], |r| {
                Ok(CredentialUsername {
                    username: r.get(0)?,
                    attempts: r.get(1)?,
                    source_ips: r.get(2)?,
                })
            })
            .map_err(|e| Error::Store(e.to_string()))?
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| Error::Store(e.to_string()))?;
        Ok(CredentialProfile {
            total,
            source_ips,
            distinct_users,
            top_sources,
            top_usernames,
        })
    }
}

use std::sync::MutexGuard;

#[cfg(test)]
mod tests {
    use super::*;

    fn open_tmp(tag: &str) -> (std::path::PathBuf, CredentialStore) {
        let dir = std::env::temp_dir().join(format!("asg-credstore-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("credentials.db");
        let store = CredentialStore::open(&path).unwrap();
        (path, store)
    }

    /// 测试用的最简记录（画像不关心端口/监听器/哈希）。
    fn cred<'a>(ts: i64, ip: &'a str, user: &'a str) -> CredentialRecord<'a> {
        CredentialRecord {
            ts,
            remote_ip: ip,
            remote_port: 0,
            listener: "ssh",
            protocol: "ssh",
            username: user,
            pass_hash: "",
        }
    }

    /// T3：来源/用户名聚合与排序、窗口过滤、lower(username) 合并与展示。
    #[test]
    fn profile_aggregates_window_and_orders() {
        let (path, store) = open_tmp("profile");
        let now = aisafeguard_core::now_ts();
        let since = now - 30 * 86400;
        for r in [
            // 来源 1：3 次，两个去重用户名（Root/root 合并），最近 now-10
            cred(now - 10, "10.0.0.1", "Root"),
            cred(now - 20, "10.0.0.1", "root"),
            cred(now - 30, "10.0.0.1", "admin"),
            // 来源 2：3 次，单一用户名（ADMIN 并入 admin），最近 now-40
            cred(now - 40, "10.0.0.2", "ADMIN"),
            cred(now - 50, "10.0.0.2", "admin"),
            cred(since, "10.0.0.2", "admin"), // 恰在窗口起点：包含
            // 来源 3：窗口内 1 次 + 窗口外 1 次（不计入）
            cred(now - 60, "10.0.0.3", "Oracle"),
            cred(since - 1, "10.0.0.3", "oracle"),
        ] {
            store.insert(r).unwrap();
        }

        let p = store.profile(since, 10).unwrap();
        assert_eq!(p.total, 7);
        assert_eq!(p.source_ips, 3);
        assert_eq!(p.distinct_users, 3); // root / admin / oracle

        // 来源：attempts 降序；同次数按 remote_ip 升序兜底
        assert_eq!(
            p.top_sources,
            vec![
                CredentialSource {
                    remote_ip: "10.0.0.1".into(),
                    attempts: 3,
                    distinct_users: 2,
                    last_ts: now - 10,
                },
                CredentialSource {
                    remote_ip: "10.0.0.2".into(),
                    attempts: 3,
                    distinct_users: 1,
                    last_ts: now - 40,
                },
                CredentialSource {
                    remote_ip: "10.0.0.3".into(),
                    attempts: 1,
                    distinct_users: 1,
                    last_ts: now - 60,
                },
            ]
        );

        // 用户名：source_ips 降序 → attempts 降序 → 名称升序；展示小写
        assert_eq!(
            p.top_usernames,
            vec![
                CredentialUsername {
                    username: "admin".into(),
                    attempts: 4,
                    source_ips: 2,
                },
                CredentialUsername {
                    username: "root".into(),
                    attempts: 2,
                    source_ips: 1,
                },
                CredentialUsername {
                    username: "oracle".into(),
                    attempts: 1,
                    source_ips: 1,
                },
            ]
        );

        // top N 截断
        let top2 = store.profile(since, 2).unwrap();
        assert_eq!(top2.top_sources.len(), 2);
        assert_eq!(top2.top_usernames.len(), 2);
        assert_eq!(top2.top_usernames[1].username, "root");

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// T3：空库返回全 0/空 vec，不报错。
    #[test]
    fn profile_empty_db_is_zeroed() {
        let (path, store) = open_tmp("profile-empty");
        let p = store
            .profile(aisafeguard_core::now_ts() - 30 * 86400, 10)
            .unwrap();
        assert_eq!(p, CredentialProfile::default());
        assert!(p.top_sources.is_empty());
        assert!(p.top_usernames.is_empty());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// T3：窗口语义锁定为 `ts >= since`——起点那一秒包含，前一秒排除。
    #[test]
    fn profile_window_boundary_inclusive() {
        let (path, store) = open_tmp("profile-boundary");
        let since = aisafeguard_core::now_ts() - 30 * 86400;
        store.insert(cred(since, "7.7.7.7", "edge")).unwrap();
        store.insert(cred(since - 1, "8.8.8.8", "outside")).unwrap();

        let p = store.profile(since, 10).unwrap();
        assert_eq!(p.total, 1);
        assert_eq!(p.source_ips, 1);
        assert_eq!(p.distinct_users, 1);
        assert_eq!(p.top_sources.len(), 1);
        assert_eq!(p.top_sources[0].remote_ip, "7.7.7.7");
        assert_eq!(p.top_sources[0].last_ts, since);
        assert_eq!(p.top_usernames[0].username, "edge");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    /// T3：完全并列的用户名按 username 升序确定；top=0 列表为空但汇总仍正确。
    #[test]
    fn profile_tie_break_and_zero_top() {
        let (path, store) = open_tmp("profile-ties");
        let now = aisafeguard_core::now_ts();
        let since = now - 30 * 86400;
        // secret_y 先插入，排序仍须按用户名升序给出 secret_x → secret_y
        store.insert(cred(now, "5.5.5.5", "secret_y")).unwrap();
        store.insert(cred(now, "6.6.6.6", "secret_x")).unwrap();

        let p = store.profile(since, 10).unwrap();
        assert_eq!(p.total, 2);
        assert_eq!(p.source_ips, 2);
        assert_eq!(p.distinct_users, 2);
        let names: Vec<&str> = p
            .top_usernames
            .iter()
            .map(|u| u.username.as_str())
            .collect();
        assert_eq!(names, vec!["secret_x", "secret_y"]);
        assert!(
            p.top_usernames
                .iter()
                .all(|u| u.source_ips == 1 && u.attempts == 1)
        );

        // top=0：只截断列表，不影响汇总
        let z = store.profile(since, 0).unwrap();
        assert!(z.top_sources.is_empty());
        assert!(z.top_usernames.is_empty());
        assert_eq!(z.total, 2);
        assert_eq!(z.source_ips, 2);
        assert_eq!(z.distinct_users, 2);

        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn insert_query_and_prune_roundtrip() {
        let (path, store) = open_tmp("roundtrip");
        let now = aisafeguard_core::now_ts();
        fn rec<'a>(
            ts: i64,
            ip: &'a str,
            port: u16,
            lst: &'a str,
            proto: &'a str,
            user: &'a str,
            hash: &'a str,
        ) -> CredentialRecord<'a> {
            CredentialRecord {
                ts,
                remote_ip: ip,
                remote_port: port,
                listener: lst,
                protocol: proto,
                username: user,
                pass_hash: hash,
            }
        }
        store
            .insert(rec(
                now,
                "9.9.9.9",
                4444,
                "ssh",
                "ssh",
                "root",
                "$argon2id$AAA",
            ))
            .unwrap();
        store
            .insert(rec(now, "9.9.9.9", 4444, "mysql", "mysql", "ROOT", ""))
            .unwrap();
        store
            .insert(rec(
                now - 40 * 86400,
                "8.8.8.8",
                1,
                "ssh",
                "ssh",
                "admin",
                "$argon2id$BBB",
            ))
            .unwrap();

        // 用户名按 lower 归一去重
        let names = store.usernames_by_ip("9.9.9.9", now - 60).unwrap();
        assert_eq!(names, vec!["root"]);
        // 跨协议同哈希
        store
            .insert(rec(
                now,
                "9.9.9.9",
                5555,
                "mysql",
                "mysql",
                "deploy",
                "$argon2id$AAA",
            ))
            .unwrap();
        assert_eq!(
            store
                .hash_protocol_count("9.9.9.9", "$argon2id$AAA", now - 60)
                .unwrap(),
            2
        );
        assert_eq!(
            store
                .hash_protocol_count("9.9.9.9", "$argon2id$CCC", now - 60)
                .unwrap(),
            0
        );
        // 保留期清理
        let pruned = store.prune(30).unwrap();
        assert_eq!(pruned, 1);
        assert_eq!(store.count().unwrap(), 3);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "凭证库文件权限必须 0600");
        }
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}
