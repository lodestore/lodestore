use std::collections::{HashMap, VecDeque};
use std::hash::Hash;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Json;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header::RETRY_AFTER};
use axum::response::{IntoResponse, Response};
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use sha2::{Digest, Sha256};
use tonic::Status;

use crate::config::{Config, parse_proxies};
use crate::error::{ApiError, ErrorBody, ErrorCode};

const LOGIN_PER_USER_PER_MINUTE: u32 = 5;
const LOGIN_PER_CLIENT_PER_MINUTE: u32 = 30;
const SETUP_PER_MINUTE: u32 = 10;
const LINK_PER_MINUTE: u32 = 10;
pub const DEMO_PER_MINUTE: u32 = 30;
const ENROLL_PER_MINUTE: u32 = 20;
const WINDOW: Duration = Duration::from_secs(60);
const LOGIN_PER_NAME_PER_HOUR: u32 = 60;
const NAME_WINDOW: Duration = Duration::from_secs(3600);
const KNOWN_BUCKETS_PER_NAME: usize = 16;
const STEP_UP_FAILURES_PER_SESSION: u32 = 5;
/// The sign-ins and password changes of one user who is not an administrator,
/// which the limit on the audit log does not stop.
pub const PASSWORD_PER_USER_PER_HOUR: u32 = 60;
pub const PROBES_PER_SESSION: u32 = 2;
pub const PROBES_PER_MINUTE: u32 = 30;
const PROBE_BUSY_RETRY_AFTER_S: u64 = 5;
const PRUNE_ABOVE: usize = 4096;
const MAX_KEY_USERNAME_CHARS: usize = 64;

struct Attempts<K> {
    limit: u32,
    window: Duration,
    seen: Mutex<HashMap<K, (Instant, u32)>>,
}

impl<K: Hash + Eq + Clone> Attempts<K> {
    fn new(limit: u32, window: Duration) -> Self {
        Attempts {
            limit,
            window,
            seen: Mutex::new(HashMap::new()),
        }
    }

    fn hit(&self, key: &K) -> Result<(), u64> {
        let now = Instant::now();
        let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        if seen.len() > PRUNE_ABOVE {
            seen.retain(|_, (start, _)| now.duration_since(*start) < self.window);
        }
        let entry = seen.entry(key.clone()).or_insert((now, 0));
        if now.duration_since(entry.0) >= self.window {
            *entry = (now, 0);
        }
        if entry.1 >= self.limit {
            let wait = self.window.saturating_sub(now.duration_since(entry.0));
            return Err(wait.as_secs().max(1));
        }
        entry.1 += 1;
        Ok(())
    }

    fn refund(&self, key: &K) {
        let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = seen.get_mut(key) {
            entry.1 = entry.1.saturating_sub(1);
            if entry.1 == 0 {
                seen.remove(key);
            }
        }
    }
}

#[derive(Clone)]
pub struct Limits {
    login_user: Arc<Attempts<(IpAddr, String)>>,
    login_client: Arc<Attempts<IpAddr>>,
    login_name: Arc<Attempts<[u8; 2]>>,
    known: Arc<Mutex<HashMap<String, VecDeque<IpAddr>>>>,
    step_up_failures: Arc<Mutex<HashMap<Vec<u8>, u32>>>,
    password_use: Arc<Attempts<String>>,
    probes_running: Arc<Mutex<HashMap<Vec<u8>, u32>>>,
    probes: Arc<Attempts<Vec<u8>>>,
    setup: Arc<Attempts<IpAddr>>,
    link: Arc<Attempts<IpAddr>>,
    demo: Arc<Attempts<IpAddr>>,
    enroll: Arc<DefaultKeyedRateLimiter<IpAddr>>,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            login_user: Arc::new(Attempts::new(LOGIN_PER_USER_PER_MINUTE, WINDOW)),
            login_client: Arc::new(Attempts::new(LOGIN_PER_CLIENT_PER_MINUTE, WINDOW)),
            login_name: Arc::new(Attempts::new(LOGIN_PER_NAME_PER_HOUR, NAME_WINDOW)),
            known: Arc::default(),
            step_up_failures: Arc::default(),
            password_use: Arc::new(Attempts::new(PASSWORD_PER_USER_PER_HOUR, NAME_WINDOW)),
            probes_running: Arc::default(),
            probes: Arc::new(Attempts::new(PROBES_PER_MINUTE, WINDOW)),
            setup: Arc::new(Attempts::new(SETUP_PER_MINUTE, WINDOW)),
            link: Arc::new(Attempts::new(LINK_PER_MINUTE, WINDOW)),
            demo: Arc::new(Attempts::new(DEMO_PER_MINUTE, WINDOW)),
            enroll: Arc::new(RateLimiter::keyed(Quota::per_minute(
                NonZeroU32::new(ENROLL_PER_MINUTE).expect("a non-zero quota"),
            ))),
        }
    }
}

/// IPv6 clients are keyed by their /56, the block providers commonly hand a customer.
pub(crate) fn bucket(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 72))),
        v4 => v4,
    }
}

fn user_key(ip: IpAddr, username: &str) -> (IpAddr, String) {
    (
        bucket(ip),
        username.chars().take(MAX_KEY_USERNAME_CHARS).collect(),
    )
}

/// The key of `check_login_name`. Names share 65536 keys, so that a client sending new names
/// cannot grow the map without bound. A name that exists has the same kind of key as one that
/// does not: names that share a key would otherwise tell the two apart.
pub fn name_key(username: &str) -> [u8; 2] {
    let hash = Sha256::digest(username);
    [hash[0], hash[1]]
}

impl Limits {
    /// Counts a login attempt before the password is checked, so parallel
    /// guesses cannot slip past the limit. A success gives the attempt back,
    /// which keeps the administrator signing in even after typos, and a
    /// client or username that fails repeatedly only locks out itself.
    pub fn check_login(&self, ip: IpAddr, username: &str) -> Result<(), GuardError> {
        let key = user_key(ip, username);
        self.login_user.hit(&key).map_err(GuardError::RateLimited)?;
        if let Err(wait) = self.login_client.hit(&key.0) {
            self.login_user.refund(&key);
            return Err(GuardError::RateLimited(wait));
        }
        Ok(())
    }

    /// Counts a failed-login budget for one name, with an account or not, across every
    /// address, so rotating clients cannot guess one password forever. An
    /// address bucket that already signed in as this account (or a request
    /// carrying its live session) is neither counted nor blocked, so an
    /// attacker cannot lock the administrator out. Returns whether an attempt
    /// was counted; pass that to `name_released`.
    pub fn check_login_name(
        &self,
        ip: IpAddr,
        username: &str,
        user_id: Option<&str>,
        has_session: bool,
    ) -> Result<bool, GuardError> {
        if has_session || user_id.is_some_and(|id| self.is_known(ip, id)) {
            return Ok(false);
        }
        self.login_name
            .hit(&name_key(username))
            .map_err(GuardError::RateLimited)?;
        Ok(true)
    }

    fn is_known(&self, ip: IpAddr, user_id: &str) -> bool {
        let known = self.known.lock().unwrap_or_else(|p| p.into_inner());
        known
            .get(user_id)
            .is_some_and(|buckets| buckets.contains(&bucket(ip)))
    }

    /// Gives back what `check_login` and `check_login_name` took when no
    /// password was judged, for instance because the server was busy.
    pub fn login_released(&self, ip: IpAddr, username: &str) {
        let key = user_key(ip, username);
        self.login_user.refund(&key);
        self.login_client.refund(&key.0);
    }

    pub fn name_released(&self, username: &str, counted: bool) {
        if counted {
            self.login_name.refund(&name_key(username));
        }
    }

    pub fn login_succeeded(&self, ip: IpAddr, username: &str) {
        self.login_released(ip, username);
    }

    /// Remembers the address as one where the user has signed in. Known addresses live in
    /// memory only and are forgotten on restart.
    pub fn remember(&self, ip: IpAddr, user_id: &str) {
        let mut known = self.known.lock().unwrap_or_else(|p| p.into_inner());
        let buckets = known.entry(user_id.to_owned()).or_default();
        let bucket = bucket(ip);
        if !buckets.contains(&bucket) {
            if buckets.len() >= KNOWN_BUCKETS_PER_NAME {
                buckets.pop_front();
            }
            buckets.push_back(bucket);
        }
    }

    /// Counts a wrong password at step-up against the session. Returns true on
    /// the fifth in a row: the caller ends the session, so a stolen cookie
    /// cannot keep guessing the password through step-up. Memory only; a
    /// restart forgets the count.
    pub fn step_up_failed(&self, session: &[u8]) -> bool {
        let mut failures = self
            .step_up_failures
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if failures.len() > PRUNE_ABOVE {
            failures.clear();
        }
        let count = failures.entry(session.to_vec()).or_insert(0);
        *count += 1;
        if *count < STEP_UP_FAILURES_PER_SESSION {
            return false;
        }
        failures.remove(session);
        true
    }

    pub fn step_up_succeeded(&self, session: &[u8]) {
        let mut failures = self
            .step_up_failures
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        failures.remove(session);
    }

    /// Counts a correct password of `user_id` that is about to open a session.
    /// Wrong ones have limits of their own.
    pub fn check_password_use(&self, user_id: &str) -> Result<(), GuardError> {
        self.password_use
            .hit(&user_id.to_string())
            .map_err(GuardError::RateLimited)
    }

    /// Takes a place for a connection to an address the request names, so the
    /// server cannot be used as a fast network scanner.
    pub fn probe(&self, session: &[u8]) -> Result<ProbePermit, ApiError> {
        let permit = {
            let mut running = self
                .probes_running
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            let count = running.entry(session.to_vec()).or_insert(0);
            if *count >= PROBES_PER_SESSION {
                return Err(ApiError::TooManyRuns {
                    message: "Two connection checks are already running in this session. Wait for one to finish."
                        .into(),
                    retry_after_s: PROBE_BUSY_RETRY_AFTER_S,
                });
            }
            *count += 1;
            ProbePermit {
                running: self.probes_running.clone(),
                session: session.to_vec(),
            }
        };
        self.probes
            .hit(&permit.session)
            .map_err(|retry_after_s| ApiError::TooManyRuns {
                message: "Too many connection checks in a minute. Try again shortly.".into(),
                retry_after_s,
            })?;
        Ok(permit)
    }

    pub fn check_setup(&self, ip: IpAddr) -> Result<(), GuardError> {
        self.setup.hit(&bucket(ip)).map_err(GuardError::RateLimited)
    }

    pub fn setup_succeeded(&self, ip: IpAddr) {
        self.setup_released(ip);
    }

    /// Gives the attempt back when no setup was judged, for instance because
    /// the server was busy.
    pub fn setup_released(&self, ip: IpAddr) {
        self.setup.refund(&bucket(ip));
    }

    pub fn check_link(&self, ip: IpAddr) -> Result<(), GuardError> {
        self.link.hit(&bucket(ip)).map_err(GuardError::RateLimited)
    }

    /// Gives the attempt back for a link that works, so only guesses count.
    pub fn link_released(&self, ip: IpAddr) {
        self.link.refund(&bucket(ip));
    }

    pub fn check_demo(&self, ip: IpAddr) -> Result<(), GuardError> {
        self.demo.hit(&bucket(ip)).map_err(GuardError::RateLimited)
    }

    pub fn check_enroll(&self, ip: IpAddr) -> Result<(), Status> {
        let ip = bucket(ip);
        if self.enroll.len() > PRUNE_ABOVE {
            self.enroll.retain_recent();
        }
        self.enroll
            .check_key(&ip)
            .map_err(|_| Status::resource_exhausted("too many enrollment attempts, retry later"))
    }
}

/// One running connection check of a session; dropping it frees the place,
/// however the request ended.
#[derive(Debug)]
pub struct ProbePermit {
    running: Arc<Mutex<HashMap<Vec<u8>, u32>>>,
    session: Vec<u8>,
}

impl Drop for ProbePermit {
    fn drop(&mut self) {
        let mut running = self.running.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(count) = running.get_mut(&self.session) {
            *count -= 1;
            if *count == 0 {
                running.remove(&self.session);
            }
        }
    }
}

/// The address a request counts against. Behind a reverse proxy listed in
/// `trusted_proxies` this is the closest address in `X-Forwarded-For` that
/// does not belong to a trusted proxy; otherwise it is the TCP peer.
pub fn client_ip(config: &Config, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
    let peer = peer.ip();
    let Ok(proxies) = parse_proxies(&config.trusted_proxies) else {
        return peer;
    };
    let trusted = |ip: IpAddr| proxies.iter().any(|net| net.contains(ip));
    if proxies.is_empty() || !trusted(peer) {
        return peer;
    }
    headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .rev()
        .filter_map(|s| s.trim().parse::<IpAddr>().ok())
        .find(|ip| !trusted(*ip))
        .unwrap_or(peer)
}

/// Rate-limited and busy responses carry a Retry-After header.
#[derive(Debug)]
pub enum GuardError {
    Api(ApiError),
    RateLimited(u64),
    Busy(u64),
}

impl<E: Into<ApiError>> From<E> for GuardError {
    fn from(e: E) -> Self {
        GuardError::Api(e.into())
    }
}

fn retry_response(status: StatusCode, code: &'static str, message: &str, secs: u64) -> Response {
    let mut response = (
        status,
        Json(ErrorBody {
            code: code.to_string(),
            message: message.to_string(),
            action: None,
        }),
    )
        .into_response();
    response.extensions_mut().insert(ErrorCode(code));
    response
        .headers_mut()
        .insert(RETRY_AFTER, HeaderValue::from(secs));
    response
}

impl IntoResponse for GuardError {
    fn into_response(self) -> Response {
        match self {
            GuardError::Api(e) => e.into_response(),
            GuardError::RateLimited(secs) => retry_response(
                StatusCode::TOO_MANY_REQUESTS,
                "rate_limited",
                "too many requests",
                secs,
            ),
            GuardError::Busy(secs) => retry_response(
                StatusCode::SERVICE_UNAVAILABLE,
                "busy",
                "the server is busy, try again shortly",
                secs,
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn ipv6_clients_share_a_slash_56() {
        assert_eq!(
            bucket(ip("2001:db8:1:2:aaaa::1")),
            bucket(ip("2001:db8:1:2:bbbb::9"))
        );
        assert_eq!(
            bucket(ip("2001:db8:0:ab::1")),
            bucket(ip("2001:db8:0:ff::2"))
        );
        assert_ne!(
            bucket(ip("2001:db8:0:100::1")),
            bucket(ip("2001:db8:0:ff::1"))
        );
        assert_eq!(bucket(ip("::ffff:192.0.2.1")), ip("192.0.2.1"));
    }

    #[test]
    fn failures_lock_out_only_their_own_client_and_user() {
        let limits = Limits::default();
        let attacker = ip("198.51.100.7");
        for _ in 0..5 {
            limits.check_login(attacker, "admin").unwrap();
        }
        assert!(matches!(
            limits.check_login(attacker, "admin"),
            Err(GuardError::RateLimited(secs)) if (1..=60).contains(&secs)
        ));
        limits.check_login(ip("203.0.113.9"), "admin").unwrap();
        limits.check_login(attacker, "someone-else").unwrap();
    }

    #[test]
    fn rotating_usernames_hits_the_client_limit_and_success_refunds() {
        let limits = Limits::default();
        let client = ip("198.51.100.8");
        for n in 0..30 {
            limits.check_login(client, &format!("user{n}")).unwrap();
        }
        assert!(limits.check_login(client, "user30").is_err());

        let admin = ip("198.51.100.9");
        for _ in 0..20 {
            limits.check_login(admin, "admin").unwrap();
            limits.login_succeeded(admin, "admin");
        }
    }

    #[test]
    fn login_name_limit_spares_known_buckets() {
        let limits = Limits::default();
        let (name, id) = ("olena", Some("user-1"));
        let known = ip("203.0.113.1");
        assert!(limits.check_login_name(known, name, id, false).unwrap());
        limits.name_released(name, true);
        limits.remember(known, "user-1");
        assert_eq!(limits.login_name.seen.lock().unwrap().len(), 0);

        for n in 0..60u8 {
            let from = ip(&format!("10.0.0.{n}"));
            assert!(limits.check_login_name(from, name, id, false).unwrap());
        }
        assert!(matches!(
            limits.check_login_name(ip("10.0.1.1"), name, id, false),
            Err(GuardError::RateLimited(secs)) if (1..=3600).contains(&secs)
        ));
        let key = name_key(name);
        let before = limits.login_name.seen.lock().unwrap()[&key].1;
        assert!(!limits.check_login_name(known, name, id, false).unwrap());
        assert!(
            !limits
                .check_login_name(ip("10.0.1.1"), name, id, true)
                .unwrap()
        );
        assert_eq!(limits.login_name.seen.lock().unwrap()[&key].1, before);

        let v6 = ip("2001:db8:0:ab::1");
        limits.remember(v6, "user-2");
        assert!(
            !limits
                .check_login_name(ip("2001:db8:0:ff::2"), "vera", Some("user-2"), false)
                .unwrap()
        );

        for n in 0..40u8 {
            limits.remember(ip(&format!("192.0.2.{n}")), "user-3");
        }
        let known = limits.known.lock().unwrap();
        assert_eq!(known["user-3"].len(), KNOWN_BUCKETS_PER_NAME);
        assert!(!known["user-3"].contains(&ip("192.0.2.0")));
    }

    #[test]
    fn names_share_a_bounded_set_of_keys() {
        let keys: std::collections::HashSet<_> = (0..200_000)
            .map(|n| name_key(&format!("user{n}")))
            .collect();
        assert!((50_000..=65_536).contains(&keys.len()), "{}", keys.len());
    }

    #[test]
    fn name_attempts_are_refunded_when_released() {
        let limits = Limits::default();
        for n in 0..100u8 {
            let from = ip(&format!("10.1.0.{n}"));
            let counted = limits
                .check_login_name(from, "olena", Some("user-1"), false)
                .unwrap();
            limits.name_released("olena", counted);
        }
    }

    #[test]
    fn names_that_do_not_exist_never_reach_the_name_limit() {
        let limits = Limits::default();
        for n in 0..10_000u32 {
            let _ = limits.check_login(ip("198.51.100.30"), &format!("ghost{n}"));
            limits.login_released(ip("198.51.100.30"), &format!("ghost{n}"));
        }
        assert!(limits.login_name.seen.lock().unwrap().is_empty());
    }

    #[test]
    fn busy_is_503_with_retry_after() {
        let response = GuardError::Busy(2).into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(response.headers()[RETRY_AFTER], "2");
    }

    #[test]
    fn demo_sign_ins_are_limited_per_client_and_never_refunded() {
        let limits = Limits::default();
        let visitor = ip("198.51.100.20");
        for _ in 0..DEMO_PER_MINUTE {
            limits.check_demo(visitor).unwrap();
        }
        assert!(matches!(
            limits.check_demo(visitor),
            Err(GuardError::RateLimited(secs)) if (1..=60).contains(&secs)
        ));
        limits.check_demo(ip("203.0.113.20")).unwrap();
    }

    fn headers(forwarded: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", forwarded.parse().unwrap());
        h
    }

    #[test]
    fn forwarded_for_is_trusted_only_from_listed_proxies() {
        let config = Config {
            trusted_proxies: vec!["10.0.0.0/8".into()],
            ..Config::default()
        };
        let peer = |text: &str| SocketAddr::new(ip(text), 40000);
        let forged = headers("1.1.1.1, 198.51.100.5, 10.0.0.2");
        assert_eq!(
            client_ip(&config, peer("10.0.0.3"), &forged),
            ip("198.51.100.5")
        );
        assert_eq!(
            client_ip(&config, peer("192.0.2.50"), &forged),
            ip("192.0.2.50")
        );
        assert_eq!(
            client_ip(&Config::default(), peer("10.0.0.3"), &forged),
            ip("10.0.0.3")
        );
    }

    #[test]
    fn a_session_runs_two_probes_at_once() {
        let limits = Limits::default();
        let first = limits.probe(b"one").unwrap();
        let second = limits.probe(b"one").unwrap();
        for _ in 0..40 {
            assert!(matches!(
                limits.probe(b"one"),
                Err(ApiError::TooManyRuns {
                    retry_after_s: 5,
                    ..
                })
            ));
        }
        limits.probe(b"two").unwrap();
        drop(first);
        let third = limits.probe(b"one").unwrap();
        assert_eq!(limits.probes.seen.lock().unwrap()[&b"one".to_vec()].1, 3);
        drop((second, third));
        assert!(limits.probes_running.lock().unwrap().is_empty());
    }

    #[test]
    fn a_session_starts_thirty_probes_a_minute() {
        let limits = Limits::default();
        for _ in 0..30 {
            limits.probe(b"one").unwrap();
        }
        assert!(matches!(
            limits.probe(b"one"),
            Err(ApiError::TooManyRuns { retry_after_s, .. }) if (1..=60).contains(&retry_after_s)
        ));
        assert!(limits.probes_running.lock().unwrap().is_empty());
        limits.probe(b"two").unwrap();
    }
}
