use crate::common;

use std::collections::BTreeSet;

use common::{Api, TestServer, backends};
use serde_json::Value;

const DAY: i64 = 86_400_000;
const HOUR: i64 = 3_600_000;
const BASE: i64 = 1_767_225_600_000;
const TOP: i64 = 1_000_000_000_000;
const S1: &str = "postgres-wal/7300000000000000001";
const S2: &str = "postgres-wal/7300000000000000002";
const CLUSTER: &str = "postgres-cluster/7300000000000000001";

struct Row<'a> {
    host: &'a str,
    source_type: &'a str,
    source_ref: &'a str,
    time: i64,
    received: i64,
    bytes: i64,
}

fn wal<'a>(host: &'a str, source_ref: &'a str, time: i64, received: i64, bytes: i64) -> Row<'a> {
    Row {
        host,
        source_type: "postgres-wal",
        source_ref,
        time,
        received,
        bytes,
    }
}

fn files(host: &str, received: i64) -> Row<'_> {
    Row {
        host,
        source_type: "files",
        source_ref: "",
        time: received,
        received,
        bytes: 1,
    }
}

struct Seeder {
    repo: String,
    next: u64,
}

impl Seeder {
    async fn add(&mut self, ts: &TestServer, row: Row<'_>) {
        self.next += 1;
        let stats = format!(
            r#"{{"files_new":0,"files_changed":0,"files_unchanged":0,"dirs":0,"bytes_total":{},"bytes_read":0,"bytes_added":0}}"#,
            row.bytes
        );
        sqlx::query(
            "INSERT INTO snapshots (id, repository_id, host_id, hostname, time_ms, paths_json, \
             tags_json, policy_name, incomplete, errors_total, warnings_total, stats_json, \
             discovered_at, received_at, received_exact, verified_at, verified_by, source_type, \
             source_ref, bytes_total) \
             VALUES ($1, $2, $3, 'inserted', $4, '[]', '[]', 'wal-pol', 0, 0, 0, $5, $6, $6, 1, \
             $6, 'server', $7, $8, $9)",
        )
        .bind(format!("{:064x}", self.next))
        .bind(&self.repo)
        .bind(row.host)
        .bind(row.time)
        .bind(stats)
        .bind(row.received)
        .bind(row.source_type)
        .bind(row.source_ref)
        .bind(row.bytes)
        .execute(&ts.state().db.pool)
        .await
        .unwrap();
    }
}

async fn start(backend: &common::Backend, hosts: &[&str]) -> (TestServer, Api, Seeder) {
    let ts = TestServer::start(backend).await;
    let repo = ts.create_local_repository("main").await;
    for host in hosts {
        common::seed_agent(&ts, &repo, host, "[]").await;
    }
    let api = ts.api().await;
    (ts, api, Seeder { repo, next: 0 })
}

async fn json(api: &Api, path: &str) -> Value {
    let response = api.get(path).await;
    let status = response.status();
    let body = response.text().await.unwrap();
    assert_eq!(status, 200, "{path}: {body}");
    serde_json::from_str(&body).unwrap()
}

async fn status(api: &Api, path: &str) -> u16 {
    api.get(path).await.status().as_u16()
}

fn days(page: &Value) -> &Vec<Value> {
    page["wal_days"].as_array().unwrap()
}

fn key(day: &Value) -> (String, String) {
    (
        day["source_ref"].as_str().unwrap().to_string(),
        day["day"].as_str().unwrap().to_string(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_days_off_by_default() {
    for backend in backends() {
        let (ts, api, mut seed) = start(&backend, &["h1"]).await;
        seed.add(&ts, files("h1", TOP)).await;
        seed.add(&ts, wal("h1", S1, BASE, TOP - 1, 10)).await;
        let page = json(&api, "/api/v1/hosts/h1/snapshots").await;
        assert_eq!(page["total"], 2);
        assert!(days(&page).is_empty());
        let items = page["items"].as_array().unwrap();
        assert!(items[0]["source_ref"].is_null());
        assert_eq!(items[1]["source_ref"], S1);

        let ignored = json(
            &api,
            "/api/v1/hosts/h1/snapshots?fold_wal=true&source_type=files",
        )
        .await;
        assert_eq!(ignored["total"], 1);
        assert!(days(&ignored).is_empty());
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_days_fold_counts_whole_days_in_utc() {
    for backend in backends() {
        let (ts, api, mut seed) = start(&backend, &["h1"]).await;
        seed.add(&ts, files("h1", TOP)).await;
        seed.add(
            &ts,
            Row {
                source_type: "postgres-cluster",
                source_ref: CLUSTER,
                ..files("h1", TOP - 1)
            },
        )
        .await;
        for (n, source) in [S1, S2].into_iter().enumerate() {
            for day in 0..3 {
                for batch in 0..4 {
                    let time = BASE + day * DAY + batch * HOUR + 5;
                    let received = TOP - 100_000 - n as i64 * 10 - day * 1000 - batch;
                    seed.add(&ts, wal("h1", source, time, received, 100 + batch))
                        .await;
                }
            }
        }
        let page = json(&api, "/api/v1/hosts/h1/snapshots?fold_wal=true&tz=UTC").await;
        assert_eq!(page["total"], 2);
        assert_eq!(page["items"].as_array().unwrap().len(), 2);
        let rows = days(&page);
        assert_eq!(rows.len(), 6);
        let first = rows
            .iter()
            .find(|d| d["source_ref"] == S1 && d["day"] == "2026-01-02")
            .unwrap();
        assert_eq!(first["sysid"], "7300000000000000001");
        assert_eq!(first["from"], BASE + DAY);
        assert_eq!(first["to"], BASE + 2 * DAY);
        assert_eq!(first["batches"], 4);
        assert_eq!(first["bytes_total"], 100 + 101 + 102 + 103);
        assert_eq!(first["first_time"], BASE + DAY + 5);
        assert_eq!(first["last_time"], BASE + DAY + 3 * HOUR + 5);
        assert_eq!(first["policy_name"], "wal-pol");
        let order: Vec<i64> = rows
            .iter()
            .map(|d| d["last_received_at"].as_i64().unwrap())
            .collect();
        assert!(order.windows(2).all(|w| w[0] >= w[1]));
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_days_follow_clock_changes() {
    for backend in backends() {
        let (ts, api, mut seed) = start(&backend, &["h1"]).await;
        for (n, time) in [1_792_873_800_000, 1_792_877_400_000, 1_792_963_800_000]
            .into_iter()
            .enumerate()
        {
            seed.add(&ts, wal("h1", S1, time, TOP - n as i64, 1)).await;
        }
        let page = json(
            &api,
            "/api/v1/hosts/h1/snapshots?fold_wal=true&tz=Europe/Kyiv",
        )
        .await;
        let rows = days(&page);
        assert_eq!(rows.len(), 2, "{rows:?}");
        let by = |day: &str| rows.iter().find(|d| d["day"] == day).unwrap();
        let (before, change) = (by("2026-10-24"), by("2026-10-25"));
        assert_eq!(before["batches"], 1);
        assert_eq!(change["batches"], 2);
        assert_eq!(before["to"], change["from"]);
        assert_eq!(
            change["to"].as_i64().unwrap() - change["from"].as_i64().unwrap(),
            25 * HOUR
        );
        ts.stop().await;
    }
}

async fn walk(api: &Api, host: &str, pages: u64) -> (Vec<(String, String)>, u64, Vec<Value>) {
    let mut keys = Vec::new();
    let mut batches = 0;
    let mut empty = Vec::new();
    for page in 1..=pages {
        let body = json(
            api,
            &format!("/api/v1/hosts/{host}/snapshots?fold_wal=true&tz=UTC&page={page}"),
        )
        .await;
        for day in days(&body) {
            keys.push(key(day));
            batches += day["batches"].as_u64().unwrap();
        }
        empty.push(body);
    }
    (keys, batches, empty)
}

fn distinct(keys: &[(String, String)]) -> usize {
    keys.iter().collect::<BTreeSet<_>>().len()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_days_every_day_lands_on_one_page() {
    for backend in backends() {
        let (ts, api, mut seed) = start(&backend, &["h1"]).await;
        let mut at: Vec<i64> = (0..120).map(|pos| TOP - pos * 1000).collect();
        for group in [48..=51, 98..=101] {
            let shared = at[*group.start()];
            for pos in group {
                at[pos] = shared;
            }
        }
        for received in &at {
            seed.add(&ts, files("h1", *received)).await;
        }
        for (n, source) in [S1, S2].into_iter().enumerate() {
            for day in 0..40i64 {
                let last = match day {
                    5 => at[49],
                    10 => at[99],
                    _ => TOP - day * 3000 - 500 - n as i64,
                };
                for batch in 0..3i64 {
                    let time = BASE + day * DAY + batch * HOUR;
                    seed.add(&ts, wal("h1", source, time, last - batch * 50_000, 7))
                        .await;
                }
            }
        }
        let (keys, batches, pages) = walk(&api, "h1", 4).await;
        assert_eq!(keys.len(), 80);
        assert_eq!(distinct(&keys), 80);
        assert_eq!(batches, 240);
        assert!(days(&pages[3]).is_empty());
        assert_eq!(pages[0]["total"], 120);
        assert_eq!(pages[2]["items"].as_array().unwrap().len(), 20);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_days_empty_page_window() {
    for backend in backends() {
        let (ts, api, mut seed) = start(&backend, &["h1"]).await;
        for pos in 0..120i64 {
            let received = if (49..=99).contains(&pos) {
                TOP - 49_000
            } else {
                TOP - pos * 1000
            };
            seed.add(&ts, files("h1", received)).await;
        }
        for day in 0..5i64 {
            let last = if day == 2 {
                TOP - 49_000
            } else {
                TOP - day * 777 - 1
            };
            seed.add(&ts, wal("h1", S1, BASE + day * DAY, last, 1))
                .await;
        }
        let (keys, batches, pages) = walk(&api, "h1", 4).await;
        assert_eq!(distinct(&keys), 5);
        assert_eq!(keys.len(), 5);
        assert_eq!(batches, 5);
        assert!(days(&pages[1]).is_empty());
        assert!(days(&pages[0]).iter().any(|d| d["day"] == "2026-01-03"));
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_only_host_days_land_on_one_page() {
    for backend in backends() {
        let (ts, api, mut seed) = start(&backend, &["h1"]).await;
        for (n, source) in [S1, S2].into_iter().enumerate() {
            for day in 0..3i64 {
                for batch in 0..2i64 {
                    let received = TOP - day * 10_000 - batch * 100 - n as i64;
                    seed.add(
                        &ts,
                        wal("h1", source, BASE + day * DAY + batch, received, 3),
                    )
                    .await;
                }
            }
        }
        let (keys, batches, pages) = walk(&api, "h1", 3).await;
        assert_eq!(keys.len(), 6);
        assert_eq!(distinct(&keys), 6);
        assert_eq!(batches, 12);
        assert!(pages[0]["items"].as_array().unwrap().is_empty());
        assert_eq!(days(&pages[0]).len(), 6);
        assert!(days(&pages[1]).is_empty());
        assert!(days(&pages[2]).is_empty());
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_days_reject_bad_input() {
    for backend in backends() {
        let (ts, api, _seed) = start(&backend, &["h1"]).await;
        let base = "/api/v1/hosts/h1/snapshots";
        assert_eq!(status(&api, &format!("{base}?fold_wal=true")).await, 422);
        assert_eq!(
            status(&api, &format!("{base}?fold_wal=true&tz=Mars/Base")).await,
            422
        );
        assert_eq!(status(&api, &format!("{base}?from=1")).await, 422);
        assert_eq!(status(&api, &format!("{base}?to=1")).await, 422);
        assert_eq!(
            status(&api, &format!("{base}?source_ref={S1}&from=5&to=4")).await,
            422
        );
        assert_eq!(
            status(&api, &format!("{base}?source_ref={S1}&from=4&to=4")).await,
            200
        );
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_days_expand_one_day_of_one_cluster() {
    for backend in backends() {
        let (ts, api, mut seed) = start(&backend, &["h1", "h2"]).await;
        for (n, source) in [S1, S2].into_iter().enumerate() {
            for day in 0..3i64 {
                let count = if source == S1 && day == 1 { 120 } else { 2 };
                for batch in 0..count {
                    let received = TOP - day * 1_000_000 - batch * 10 - n as i64;
                    seed.add(
                        &ts,
                        wal("h1", source, BASE + day * DAY + batch, received, 1),
                    )
                    .await;
                }
            }
        }
        seed.add(&ts, wal("h2", S1, BASE + DAY, TOP, 1)).await;

        let folded = json(&api, "/api/v1/hosts/h1/snapshots?fold_wal=true&tz=UTC").await;
        let day = days(&folded)
            .iter()
            .find(|d| d["source_ref"] == S1 && d["day"] == "2026-01-02")
            .unwrap();
        assert_eq!(day["batches"], 120);
        let (from, to) = (day["from"].as_i64().unwrap(), day["to"].as_i64().unwrap());

        let path = format!(
            "/api/v1/hosts/h1/snapshots?source_type=postgres-wal&source_ref={S1}&from={from}&to={to}"
        );
        let first = json(&api, &path).await;
        assert_eq!(first["total"], 120);
        assert_eq!(first["items"].as_array().unwrap().len(), 50);
        let last = json(&api, &format!("{path}&page=3")).await;
        assert_eq!(last["items"].as_array().unwrap().len(), 20);
        let received: Vec<i64> = first["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i["received_at"].as_i64().unwrap())
            .collect();
        assert!(received.windows(2).all(|w| w[0] >= w[1]));
        assert!(
            first["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|i| i["source_ref"] == S1)
        );

        let all = json(&api, &format!("/api/v1/hosts/h1/snapshots?source_ref={S2}")).await;
        assert_eq!(all["total"], 6);
        let foreign = json(
            &api,
            &format!("/api/v1/hosts/h2/snapshots?source_ref={S2}&from={from}&to={to}"),
        )
        .await;
        assert_eq!(foreign["total"], 0);
        let mine = json(
            &api,
            &format!("/api/v1/hosts/h2/snapshots?source_ref={S1}&from={from}&to={to}"),
        )
        .await;
        assert_eq!(mine["total"], 1);
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_days_survive_batches_timed_past_the_limit() {
    for backend in backends() {
        let (ts, api, mut seed) = start(&backend, &["h1"]).await;
        let far = 40_000_000_000_000i64;
        seed.add(&ts, wal("h1", S1, far, TOP - 1, 1)).await;
        seed.add(&ts, wal("h1", S1, far + DAY, TOP - 2, 1)).await;
        let page = json(&api, "/api/v1/hosts/h1/snapshots?fold_wal=true&tz=UTC").await;
        assert!(days(&page).is_empty());
        ts.stop().await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wal_days_far_page_is_empty() {
    for backend in backends() {
        let (ts, api, mut seed) = start(&backend, &["h1"]).await;
        seed.add(&ts, files("h1", TOP)).await;
        seed.add(&ts, wal("h1", S1, BASE, TOP - 1, 1)).await;
        let page = json(
            &api,
            "/api/v1/hosts/h1/snapshots?fold_wal=true&tz=UTC&page=18446744073709551615",
        )
        .await;
        assert!(page["items"].as_array().unwrap().is_empty());
        assert!(days(&page).is_empty());
        ts.stop().await;
    }
}
