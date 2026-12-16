use std::{
    cmp::min,
    collections::HashMap,
    net::IpAddr,
    path::PathBuf,
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
    vec,
};

use chrono::{TimeDelta, TimeZone, Utc};
use futures::{TryFutureExt, executor::block_on};
use log::{debug, error, info, warn};
use parking_lot::{RwLock, RwLockUpgradableReadGuard};
use reqwest::{IntoUrl, Url};

use crate::{
    error::Error,
    gallery_downloader::GalleryMeta,
    rpc_servers_state,
    server::ParsedCert,
    util::{create_http_client, string_to_hash},
};

const API_VERSION: i32 = 181; // For server check capabilities.
const DEFAULT_SERVER: &str = "rpc.hentaiathome.net";

type RequestError = Box<dyn std::error::Error + Send + Sync>;

pub struct RPCClient {
    api_base: RwLock<Url>,
    clock_offset: AtomicI64,
    id: i32,
    key: String,
    reqwest: reqwest::Client,
    rpc_servers: RwLock<Vec<String>>,
    /// Where the current `rpc_servers` list is mirrored on disk, so consumers
    /// outside the process can read it (see `rpc_servers_state`).
    rpc_servers_state: PathBuf,
    running: AtomicBool,
    settings: Arc<Settings>,
}

pub struct Settings {
    size_limit: AtomicU64,
    throttle_bytes: AtomicU64,
    disable_logging: AtomicBool,
    max_connection: AtomicU64,
    disable_ip_check: bool,
}

/// Result of a `connect_check` / `client_start` call.
pub enum ConnectCheckResult {
    /// Server accepted the startup notification and confirmed connectivity.
    Ok,
    /// Server could not reach the client on the registered port (`FAIL_CONNECT_TEST`).
    /// This is retryable: once the DNAT rule is in place the next attempt will succeed.
    ConnectTestFail,
    /// Any other failure (wrong config, duplicate client, etc.). Do not retry.
    Fatal,
}

pub struct InitSettings {
    client_port: u16,
    client_host: String,
    verify_cache: bool,
    static_range: Vec<String>,
}

impl InitSettings {
    pub fn client_port(&self) -> u16 {
        self.client_port
    }

    pub fn client_host(&self) -> &str {
        self.client_host.as_ref()
    }

    pub fn verify_cache(&self) -> bool {
        self.verify_cache
    }

    pub fn static_range(&self) -> Vec<String> {
        self.static_range.clone()
    }
}

impl Settings {
    /// Get a reference to the settings's size limit.
    pub fn size_limit(&self) -> u64 {
        self.size_limit.load(Ordering::Relaxed)
    }

    pub fn max_connection(&self) -> u64 {
        let max = self.max_connection.load(Ordering::Relaxed);
        if max != 0 {
            max
        } else {
            20 + min(480, self.throttle_bytes.load(Ordering::Relaxed) / 10000)
        }
    }

    pub fn disable_logging(&self) -> bool {
        self.disable_logging.load(Ordering::Relaxed)
    }

    fn update(&self, settings: HashMap<&str, &str>) {
        if let Some(size) = settings.get("disklimit_bytes").and_then(|s| s.parse().ok()) {
            self.size_limit.store(size, Ordering::Relaxed);
        }

        if let Some(size) = settings.get("throttle_bytes").and_then(|s| s.parse().ok()) {
            self.throttle_bytes.store(size, Ordering::Relaxed);
        }

        let disable_logging = settings.get("disable_logging").and_then(|s| s.parse().ok()).unwrap_or(false);
        self.disable_logging.store(disable_logging, Ordering::Relaxed);
    }
}

impl RPCClient {
    pub fn new(
        id: i32,
        key: &str,
        disable_ip_check: bool,
        max_connection: u64,
        bootstrap_server: Option<&str>,
        local_addr: Option<IpAddr>,
        rpc_servers_state: PathBuf,
    ) -> Self {
        if disable_ip_check {
            warn!("Disable server command ip check!");
        }
        if max_connection > 0 {
            warn!("Override max connection: {}", max_connection);
        }

        let host = bootstrap_server.unwrap_or(DEFAULT_SERVER);
        Self {
            api_base: RwLock::new(Url::parse(format!("http://{host}/16/rpc?clientbuild={API_VERSION}").as_str()).unwrap()),
            clock_offset: AtomicI64::new(0),
            id,
            key: key.to_string(),
            reqwest: create_http_client(Duration::from_secs(600), None, local_addr),
            rpc_servers: RwLock::new(vec![]),
            rpc_servers_state,
            running: AtomicBool::new(false),
            settings: Arc::new(Settings {
                size_limit: AtomicU64::new(u64::MAX),
                throttle_bytes: AtomicU64::new(0),
                disable_logging: AtomicBool::new(false),
                max_connection: AtomicU64::new(max_connection),
                disable_ip_check,
            }),
        }
    }

    pub fn id(&self) -> i32 {
        self.id
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    pub async fn login(&self) -> Result<InitSettings, Error> {
        // Version & time check
        if let Some((min, new)) = self.check_stat().await? {
            if min > API_VERSION {
                return Err(Error::VersionTooOld);
            } else if new > API_VERSION {
                info!("A new client version is available.");
            }
        }

        // Login
        let res = self.send_action("client_login", None).await;
        if res.is_err() {
            return Err(Error::connection_error("Failed to get a login response from server."));
        }

        let res = res.unwrap();
        if res.is_ok() {
            let map = res.to_map();

            let client_port = map
                .get("port")
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| Error::InitSettingsMissing("port".to_string()))?;
            let client_host = map
                .get("host")
                .copied()
                .ok_or_else(|| Error::InitSettingsMissing("host".to_string()))?
                .to_owned();
            let verify_cache = map.get("verify_cache").and_then(|s| s.parse().ok()).unwrap_or(false);
            let static_range = map
                .get("static_ranges")
                .map(|s| s.split(';').map(|s| s.to_string()).collect())
                .unwrap_or_default();

            self.update_settings(map);

            Ok(InitSettings {
                client_port,
                client_host,
                verify_cache,
                static_range,
            })
        } else {
            Err(Error::ApiResponseFail {
                fail_code: res.status,
                message: res.data.join("\n"),
            })
        }
    }

    pub async fn get_cert(&self) -> Option<ParsedCert> {
        self.reqwest
            .get(self.build_url("get_cert", "", None))
            .send()
            .and_then(|res| async { res.error_for_status() })
            .and_then(|res| res.bytes())
            .await
            .inspect_err(|err| error!("Download cert error: {err}"))
            .ok()
            .and_then(|data| ParsedCert::from_p12(&data, &self.key))
    }

    pub async fn get_purgelist(&self, delta_time: u64) -> Option<Vec<String>> {
        if let Ok(res) = self.send_action("get_blacklist", Some(&delta_time.to_string())).await
            && res.is_ok()
        {
            return Some(res.data);
        }
        None
    }

    /// Get a reference to the rpcclient's settings.
    pub fn settings(&self) -> Arc<Settings> {
        self.settings.clone()
    }

    pub fn get_timestemp(&self) -> i64 {
        let offset = TimeDelta::try_seconds(self.clock_offset.load(Ordering::Relaxed)).unwrap_or_default();
        Utc::now().checked_add_signed(offset).unwrap_or_else(Utc::now).timestamp()
    }

    pub async fn connect_check(&self, settings: &InitSettings) -> ConnectCheckResult {
        if let Ok(res) = self.send_action("client_start", None).await {
            if res.is_ok() {
                self.running.store(true, Ordering::Relaxed);
                return ConnectCheckResult::Ok;
            }

            error!("Startup Failure: {}", res.status);
            match res.status {
                s if s.starts_with("FAIL_CONNECT_TEST") => {
                    warn!(
                        "The server could not reach port {} (reported host: {}). \
                         This is expected while DNAT/natmap is not yet ready. \
                         Will retry once the port becomes reachable.",
                        settings.client_port(),
                        settings.client_host()
                    );
                    return ConnectCheckResult::ConnectTestFail;
                }
                s if s.starts_with("FAIL_OTHER_CLIENT_CONNECTED") => error!(
                    r#"

************************************************************************************************************************************
The server detected that another client was already connected from this computer or local network.
You can only have one client running per public IPv4 address.
The program will now terminate.
************************************************************************************************************************************

"#
                ),
                s if s.starts_with("FAIL_CID_IN_USE") => error!(
                    r#"

************************************************************************************************************************************
The server detected that another client is already using this Client ID.
If the client was not shut down properly and your IP changed, you may have to wait up to 24 hours for the old session to time out.
If you want to run more than one client, you have to apply for additional Client IDs.
The program will now terminate.
************************************************************************************************************************************

"#
                ),
                _ => (),
            }
        }
        ConnectCheckResult::Fatal
    }

    pub async fn refresh_settings(&self) {
        info!("Refreshing Hentai@Home client settings from server...");

        if let Ok(res) = self.send_action("client_settings", None).await
            && res.is_ok()
        {
            self.update_settings(res.to_map());
        }
    }

    /// Fetch the current client settings the server has on record, as an owned
    /// key=value map. Used by the natmap port-sync flow to read the registered
    /// port and preserve the other settings when updating it.
    pub async fn fetch_client_settings(&self) -> Option<HashMap<String, String>> {
        match self.send_action("client_settings", None).await {
            Ok(res) if res.is_ok() => Some(res.to_map().into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()),
            Ok(res) => {
                warn!("client_settings returned non-OK: {}", res.status);
                None
            }
            Err(err) => {
                error!("client_settings request failed: {}", err);
                None
            }
        }
    }

    /// Tell the server to suspend this client. The natmap port-sync flow calls
    /// this before updating the registered port on the web settings page, as
    /// the server rejects settings changes while a client is active.
    pub async fn suspend(&self) {
        match self.send_action("client_suspend", None).await {
            Ok(res) if res.is_ok() => info!("Client suspended"),
            // Expected pre-startup and after an unclean shutdown: there is no
            // live session server-side, so there is nothing to suspend — and
            // no "running" flag that would block a web-settings change.
            Ok(res) if res.status.starts_with("FAIL_NOT_LOGGED_IN") => {
                info!("client_suspend: no active server session; nothing to suspend")
            }
            Ok(res) => warn!("client_suspend returned non-OK: {}", res.status),
            Err(err) => error!("client_suspend request failed: {}", err),
        }
    }

    /// Re-notify the server that the client has started, so it re-runs its
    /// connectivity test against the (possibly changed) registered port.
    /// Returns false on failure; the caller logs and retries next cycle rather
    /// than tearing down the running client.
    pub async fn client_start(&self) -> bool {
        match self.send_action("client_start", None).await {
            Ok(res) if res.is_ok() => {
                info!("Client start notified");
                true
            }
            Ok(res) => {
                warn!("client_start returned non-OK: {}", res.status);
                false
            }
            Err(err) => {
                error!("client_start request failed: {}", err);
                false
            }
        }
    }

    pub fn is_vaild_rpc_server(&self, ip: &str) -> bool {
        self.settings.disable_ip_check || self.rpc_servers.read().iter().any(|s| s == ip)
    }

    pub async fn sr_fetch(&self, file_index: &str, xres: &str, file_id: &str) -> Option<Vec<String>> {
        let add = format!("{file_index};{xres};{file_id}");
        if let Ok(res) = self.send_action("srfetch", Some(&add)).await
            && res.is_ok()
        {
            return Some(res.data);
        }

        None
    }

    pub async fn dl_fails<T: AsRef<str>>(&self, failures: &[T]) {
        if failures.is_empty() {
            return;
        }

        let list: Vec<&str> = if failures.len() > 50 {
            // Random report 50 failures
            fastrand::choose_multiple(failures, 50).into_iter().map(|s| s.as_ref()).collect()
        } else {
            failures.iter().map(|s| s.as_ref()).collect()
        };

        let srv_res = self.send_action("dlfails", Some(&list.join(";"))).await;

        debug!("Reported {} download failures with response {}.", list.len(), if srv_res.is_ok() { "OK" } else { "Fail" });
    }

    pub async fn fetch_queue(&self, gallery: Option<&GalleryMeta>) -> Option<Vec<String>> {
        let additional = &gallery.map(|s| format!("{};{}", s.gid(), s.minxres())).unwrap_or_default();
        let url = self.build_url("fetchqueue", additional, Some("dl"));
        if let Ok(res) = self.send_request(url).await {
            debug!("Received response: {}", res);
            let lines: Vec<String> = res.lines().map(|s| s.to_string()).collect();
            match lines.first().map(String::as_str) {
                Some("INVALID_REQUEST") => {
                    warn!("Request was rejected by the server");
                }
                Some("NO_PENDING_DOWNLOADS") => (),
                _ => return Some(lines),
            }
        };

        None
    }

    pub async fn dl_fetch(&self, gid: i32, page: usize, fileindex: usize, xres: &str, retry: u8) -> Option<Vec<String>> {
        if let Ok(res) = self
            .send_action("dlfetch", Some(&format!("{};{};{};{};{}", gid, page, fileindex, xres, retry)))
            .await
        {
            if res.is_ok() {
                return Some(res.data);
            } else {
                error!("Failed to request gallery file url for fileindex={fileindex}");
            }
        }

        None
    }

    pub async fn shutdown(&self) {
        if self.running.swap(false, Ordering::Relaxed) {
            let _ = self.send_action("client_stop", None).await;
        }
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    pub async fn still_alive(&self, resume: bool) -> bool {
        if let Ok(res) = self.send_action("still_alive", Some(if resume { "resume" } else { "" })).await {
            if res.is_ok() {
                debug!("Successfully performed a stillAlive test for the server.");
                return true;
            }

            // Check error code
            match res.status {
                s if s.starts_with("TERM_BAD_NETWORK") => {
                    error!(
                        "Client is shutting down since the network is misconfigured; correct firewall/forwarding settings then restart the client."
                    );
                    return false; // Shutdown by RPC
                }
                s if s.starts_with("FAIL_NOT_LOGGED_IN") => {
                    error!("The client session is invalid, shutting down.");
                    return false;
                }
                _ => {
                    warn!("Failed stillAlive test: ({}) - will retry later", res.status);
                }
            }
        } else {
            warn!("Failed to connect to the server for the stillAlive test. This is probably a temporary connection problem.");
        }
        true
    }

    pub async fn notify_overload(&self) {
        let _ = self.send_action("overload", None).await;
    }

    async fn check_stat(&self) -> Result<Option<(i32, i32)>, Error> {
        let start_time = Instant::now();
        let body = self
            .send_request(self.build_url("server_stat", "", None))
            .await
            .map_err(|_| Error::connection_error("Failed to get initial stat from server."))?;
        let request_time = TimeDelta::from_std(start_time.elapsed()).unwrap_or_default();
        debug!("{}", body);
        let res = self.parse_response(body.as_str());

        if res.is_ok() {
            let data = res.to_map();

            let server_time = data
                .get("server_time")
                .and_then(|time| time.parse::<i64>().ok())
                .and_then(|time| Utc.timestamp_opt(time, 0).single())
                .and_then(|time| time.checked_add_signed(request_time / 4)); // connecting 1 RTT + request 1 RTT
            if let Some(time) = server_time {
                let offset = time.signed_duration_since(Utc::now());
                self.clock_offset.store(offset.num_seconds(), Ordering::Relaxed);
                debug!("Server clock offset: {}ms±{}ms", offset.num_milliseconds(), request_time.num_milliseconds());
            }

            let min_version = data.get("min_client_build").and_then(|s| s.parse().ok());
            let new_version = data.get("cur_client_build").and_then(|s| s.parse().ok());

            if let (Some(min), Some(new)) = (min_version, new_version) {
                Ok(Some((min, new)))
            } else {
                Ok(None)
            }
        } else {
            Err(Error::ApiResponseFail {
                fail_code: res.status,
                message: res.data.join("\n"),
            })
        }
    }

    async fn send_action(&self, action: &str, additional: Option<&str>) -> Result<ApiResponse, RequestError> {
        let additional = additional.unwrap_or("");
        let mut error: RequestError = Box::new(Error::connection_error("Failed to connect to server."));
        for _ in 0..3 {
            match self.send_request(self.build_url(action, additional, None)).await {
                Ok(body) => {
                    debug!("Received response: {}", body);
                    let response = self.parse_response(&body);
                    if response.is_key_expired() {
                        warn!("Server reported expired key; attempting to refresh time from server and retrying");
                        let _ = self.check_stat().await; // Sync clock
                        continue;
                    }
                    if response.is_hash_fail() {
                        warn!("Received an invalid response hash from the server");
                        error = "Received an invalid response hash from the server".into();
                        self.change_server();
                        continue;
                    }
                    return Ok(response);
                }
                Err(err) => {
                    if err.is_connect() || err.is_timeout() || err.status().is_some_and(|s| s.is_server_error()) {
                        self.change_server();
                    }
                    error = Box::new(err);
                }
            }
        }

        error!("Failed to send request: {}", error);
        Err(error)
    }

    async fn send_request<U: IntoUrl>(&self, url: U) -> Result<String, reqwest::Error> {
        let res = self.reqwest.get(url).send().await?;

        if let Err(err) = res.error_for_status_ref() {
            let status = res.status();
            let body = res.text().await.unwrap_or_default();
            warn!("Server response error: code={}, body={}", status, body);
            return Err(err);
        }

        res.text().await
    }

    fn parse_response(&self, res: &str) -> ApiResponse {
        let mut lines = res.lines();
        let status = lines.next();
        match status {
            Some(s) if s.starts_with("OK") => {
                let mut status_line = s.split("-");
                let status = status_line.next().unwrap_or_default().to_string();
                let time = status_line.next().map(i32::from_str).transpose().ok().flatten().unwrap_or_default();
                let hash = status_line.next().unwrap_or_default(); // hash from time + key + body
                let data: Vec<String> = lines.map(|s| s.to_string()).collect();

                let mut hash_body = format!("{time}-{}", self.key);
                if !data.is_empty() {
                    hash_body.push('\n');
                    hash_body.push_str(&data.join("\n"));
                }

                if !hash.is_empty() && string_to_hash(hash_body) == hash {
                    ApiResponse { status, data }
                } else {
                    let host = self.api_base.read().host().map(|h| h.to_string()).unwrap_or_default();
                    ApiResponse {
                        status: "RESPONSE_HASH_FAILED".to_string(),
                        data: vec![host],
                    }
                }
            }
            Some(s) => ApiResponse {
                status: s.to_string(),
                data: lines.map(|s| s.to_string()).collect(),
            },
            None => ApiResponse {
                status: "NO_RESPONSE".to_string(),
                data: vec![],
            },
        }
    }

    fn build_url(&self, action: &str, additional: &str, endpoint: Option<&str>) -> Url {
        let mut url = self.api_base.read().clone();
        let timestamp = &self.get_timestemp().to_string();
        let hash = string_to_hash(format!("hentai@home-{}-{}-{}-{}-{}", action, additional, self.id, timestamp, self.key));

        if let Some(endpoint) = endpoint {
            url.path_segments_mut().unwrap().pop().push(endpoint);
        }

        url.query_pairs_mut()
            .append_pair("act", action)
            .append_pair("add", additional)
            .append_pair("cid", &self.id.to_string())
            .append_pair("acttime", timestamp)
            .append_pair("actkey", &hash);

        debug!("{}", url);
        url
    }

    fn update_settings(&self, settings: HashMap<&str, &str>) {
        // Update RPC server IP
        if let Some(ips) = settings.get("rpc_server_ip") {
            let servers = rpc_servers_state::parse(ips);
            {
                *self.rpc_servers.write() = servers.clone();
            }
            debug!("Setting altered: rpc_server_ip={}", servers.join(";"));
            // Durable copy for consumers outside the process: the list lives in
            // memory only, and the one log line carrying it rotates away in
            // ~3h. Best effort — a write failure is logged and ignored.
            rpc_servers_state::persist(&self.rpc_servers_state, &servers);
            self.change_server();
        }
        // Update settings
        self.settings.update(settings);
    }

    fn change_server(&self) {
        let rpc_servers = self.rpc_servers.read();

        // Skip if no other server
        if rpc_servers.len() <= 1 {
            return;
        }

        let mut servers = rpc_servers.clone();
        drop(rpc_servers); // Release lock
        let api_base = self.api_base.upgradable_read();
        // Remove failed server
        if let Some(pos) = servers.iter().position(|x| *x == api_base.host_str().unwrap()) {
            servers.swap_remove(pos);
        }

        // Random servers
        let server = fastrand::choice(&servers).map_or(DEFAULT_SERVER, |s| s.as_str());

        // Update server
        RwLockUpgradableReadGuard::upgrade(api_base).set_host(Some(server)).unwrap();
    }
}

impl Drop for RPCClient {
    fn drop(&mut self) {
        if self.running.load(Ordering::Relaxed) {
            block_on(self.send_action("client_stop", None)).unwrap();
        }
    }
}

#[derive(Debug)]
struct ApiResponse {
    status: String,
    data: Vec<String>,
}

impl ApiResponse {
    fn is_ok(&self) -> bool {
        self.status == "OK"
    }

    fn is_key_expired(&self) -> bool {
        self.status == "KEY_EXPIRED"
    }

    fn is_hash_fail(&self) -> bool {
        self.status == "RESPONSE_HASH_FAILED"
    }

    /// Parse data to HashMap
    fn to_map(&self) -> HashMap<&str, &str> {
        let mut map = HashMap::new();
        for kv in &self.data {
            let mut pair = kv.split('=');
            let k = pair.next();
            let v = pair.next();
            if k.is_none() || v.is_none() {
                continue;
            }

            map.insert(k.unwrap(), v.unwrap());
        }

        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The state file only helps if `update_settings` is what writes it — the
    /// pure parse/format/atomic-write behaviour is covered in
    /// `rpc_servers_state::tests`, this one guards the wiring between them.
    #[test]
    fn update_settings_mirrors_the_address_list_to_the_state_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rpc_servers");
        let client = RPCClient::new(1, "key", true, 0, None, None, path.clone());

        let mut map = HashMap::new();
        map.insert("rpc_server_ip", "::ffff:1.2.3.4;5.6.7.8;;");
        client.update_settings(map);

        // Exactly the addresses, normalized, nothing else from the settings map.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "1.2.3.4\n5.6.7.8\n");
        // The in-memory list used by `change_server` is unchanged by the write.
        assert_eq!(*client.rpc_servers.read(), vec!["1.2.3.4".to_string(), "5.6.7.8".to_string()]);
    }
}
