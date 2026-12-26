//! Zero Protocol configuration file.
//!
//! Loaded from ~/.zero_protocol/config.toml on startup.
//! Falls back to built-in defaults if file not found.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZeroConfig {
    /// Default security level (1-4)
    #[serde(default = "default_level")]
    pub default_level: u8,
    /// Enable kill switch by default
    #[serde(default = "default_true")]
    pub kill_switch: bool,
    /// DNS-over-HTTPS upstream servers
    #[serde(default = "default_doh_servers")]
    pub doh_servers: Vec<String>,
    /// Use a genuine TLS 1.3 TCP connection to the guard node instead of raw UDP.
    /// When true the guard node also needs to be started with this flag set so it
    /// opens the `tls_guard_port` listener.
    /// Default: false — all existing UDP behaviour is unchanged.
    #[serde(default)]
    pub use_real_tls: bool,
    /// TCP port the guard node listens on for TLS connections.
    /// Default: 8443
    #[serde(default = "default_tls_port")]
    pub tls_guard_port: u16,
    /// Guard TLS cert as hex-encoded DER bytes.
    /// If empty, TOFU (trust-on-first-use) mode is used — the fingerprint is
    /// persisted on first connect to `~/.zero_protocol/tls_pins/`.
    #[serde(default)]
    pub tls_guard_cert_hex: String,
    /// C3-5/C3-6/C3-7 — require every circuit hop to be V3 (ML-KEM-768)
    /// capable, sourced from authenticated consensus/directory data only.
    ///
    /// Always `true` since P3-10 — `load()` forces it regardless of what
    /// `config.toml` or `ZERO_REQUIRE_V3` say, because the classical
    /// (pre-V3) client data plane no longer exists to fall back to.
    ///
    /// Path selection therefore only ever considers relays whose
    /// `ml_kem_768` capability is present, correctly encoded, and exactly
    /// `MLKEM768_EK_SIZE` (1184) bytes once decoded, as reported by
    /// `RemoteNode::is_v3_capable()` / `directory::select_path_require_v3`.
    /// A path that cannot be fully satisfied by V3-capable relays is a hard
    /// failure — `start_vpn` returns `Err`. The field is kept so existing
    /// config files and the `if require_v3` call sites still read, but
    /// setting it to `false` has no effect. See ADR 0037 for the default
    /// flip and `document/migration/progress.md` P3-2/P3-6/P3-10 for the
    /// removal that made it unconditional.
    #[serde(default = "default_true")]
    pub require_v3: bool,
    /// ADR 0038 §5: client↔guard link padding on V3 circuits (PADDING
    /// cells, 50 a second per circuit). Default on. Not used with `steady_rate`.
    /// Env override `ZERO_LINK_PADDING=0|1` (session-only).
    #[serde(default = "default_true")]
    pub link_padding: bool,
    /// ADR 0038 §5: L3 loop cells on V3 circuits. Default on.
    /// Env override `ZERO_LOOP_CELLS=0|1` (session-only).
    #[serde(default = "default_true")]
    pub loop_cells: bool,
    /// Kernel-level containment (architecture §14.2, P2-13): a packet
    /// filter whose lifetime is independent of the daemon, so traffic
    /// cannot leave in the clear if the process dies.
    ///
    /// Default **on**, and a failure to install is a refusal to connect —
    /// telling a user they are protected while they are not is the failure
    /// mode this guards against. Set `false` (or `ZERO_CONTAINMENT=0`) to
    /// connect anyway; the daemon says loudly that it is doing so, per
    /// CLAUDE.md's "never downgrade silently". Platforms with no
    /// implementation yet (macOS pf, Windows WFP) need this to connect.
    #[serde(default = "default_true")]
    pub containment: bool,
    /// Steady circuits (ADR 0055): the client sends the same number of cells every
    /// second, and gets the same number back, whatever the user does. Nobody
    /// between client and exit can then tell when, whether or how much is sent.
    ///
    /// Not set (the default): `2` at level 3, off at the others. `0` = off at every
    /// level. `1` to `4` = how fast, for all circuits together. The number is
    /// the speed limit and also what is used around the clock:
    ///
    /// | | down at most | up at most | uses |
    /// |---|---|---|---|
    /// | 1 | 140 KB/s | 70 KB/s | 0.9 GB an hour |
    /// | 2 | 560 KB/s | 280 KB/s | 3.5 GB an hour |
    /// | 3 | 1.7 MB/s | 560 KB/s | 9.3 GB an hour |
    /// | 4 | 4.5 MB/s | 1.1 MB/s | 23.3 GB an hour |
    ///
    /// Env override `ZERO_STEADY_RATE=0..4` (session-only). Other values refuse to
    /// connect.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steady_rate: Option<u8>,
    /// Hold each outbound packet for a memoryless (exponential) delay, mean
    /// `traffic_shaping::POISSON_HOLD_MEAN_MS`, instead of 0–5 ms uniform
    /// jitter. A real anonymity gain bought with ~40 ms of latency per
    /// packet, so it stays off until that cost has been measured.
    /// Env override `ZERO_POISSON_MIXING=0|1` (session-only).
    #[serde(default)]
    pub poisson_mixing: bool,

    /// Answer a program's connection request at once and send its data right
    /// behind the request to the exit (ADR 0054). Saves one round trip per
    /// connection. A connection that the exit cannot make then breaks off after
    /// it seemed to be open; turn this off for programs that mind.
    #[serde(default = "default_true")]
    pub instant_connect: bool,
}

impl Default for ZeroConfig {
    fn default() -> Self {
        Self {
            default_level: 3,
            kill_switch: true,
            doh_servers: default_doh_servers(),
            use_real_tls: false,
            tls_guard_port: 8443,
            tls_guard_cert_hex: String::new(),
            require_v3: true,
            link_padding: true,
            loop_cells: true,
            containment: true,
            steady_rate: None,
            poisson_mixing: false,
            instant_connect: true,
        }
    }
}

/// Parse a session-only on/off switch: `1`/`true`/`on` → `Some(true)`,
/// `0`/`false`/`off` → `Some(false)`, unset or anything else → `None`.
pub fn env_switch(name: &str) -> Option<bool> {
    parse_switch(&std::env::var(name).ok()?)
}

fn parse_switch(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "on" => Some(true),
        "0" | "false" | "off" => Some(false),
        _ => None,
    }
}

fn default_level() -> u8 {
    3
}
fn default_true() -> bool {
    true
}
fn default_tls_port() -> u16 {
    8443
}
fn default_doh_servers() -> Vec<String> {
    vec![
        "https://cloudflare-dns.com/dns-query".into(),
        "https://dns.google/dns-query".into(),
        "https://dns.quad9.net/dns-query".into(),
    ]
}

impl ZeroConfig {
    /// Load config from ~/.zero_protocol/config.toml
    /// Falls back to defaults if file not found or parse fails.
    /// A session-only `ZERO_DIRECTORY_MODE` env var (set by `--directory` CLI flag)
    /// overrides `directory_mode` without writing to disk.
    pub fn load() -> Self {
        let mut cfg = {
            let path = config_path();
            if let Some(p) = &path {
                if let Ok(data) = std::fs::read_to_string(p) {
                    match toml::from_str::<ZeroConfig>(&data) {
                        Ok(parsed) => parsed,
                        Err(e) => {
                            eprintln!("[config] Parse error: {} — using defaults", e);
                            Self::default()
                        }
                    }
                } else {
                    Self::default()
                }
            } else {
                Self::default()
            }
        };
        // P3-2/P3-6/P3-10: the classical (non-V3) data plane is deleted —
        // there is no second circuit builder, handshake or cell format left
        // to fall back to — so require_v3 is forced on here, after the file
        // and every env override have been read. `ZERO_REQUIRE_V3=0` and
        // `require_v3 = false` are accepted by the parser and then ignored;
        // a V3-incapable path is a hard failure, never a downgrade.
        cfg.require_v3 = true;
        // ADR 0038 §5 cover-traffic switches: `1` turns on, `0` turns off,
        // anything else leaves the config value alone.
        if let Some(on) = env_switch("ZERO_LINK_PADDING") {
            cfg.link_padding = on;
        }
        if let Some(on) = env_switch("ZERO_LOOP_CELLS") {
            cfg.loop_cells = on;
        }
        if let Some(on) = env_switch("ZERO_CONTAINMENT") {
            cfg.containment = on;
        }
        if let Some(on) = env_switch("ZERO_POISSON_MIXING") {
            cfg.poisson_mixing = on;
        }
        if let Ok(rate) = std::env::var("ZERO_STEADY_RATE") {
            // Not a number: a value that refuses to connect, rather than none.
            cfg.steady_rate = Some(rate.trim().parse().unwrap_or(u8::MAX));
        }
        cfg
    }

    /// What `steady_rate` comes to at this privacy level.
    pub fn steady_rate_at(&self, level: u8) -> u8 {
        self.steady_rate.unwrap_or(if level >= 3 { 2 } else { 0 })
    }

    /// Save config to ~/.zero_protocol/config.toml
    pub fn save(&self) {
        let Some(path) = config_path() else { return };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        match toml::to_string_pretty(self) {
            Ok(data) => {
                let _ = std::fs::write(&path, data);
                eprintln!("[config] Saved to {}", path.display());
            }
            Err(e) => eprintln!("[config] Save failed: {}", e),
        }
    }
}

fn config_path() -> Option<std::path::PathBuf> {
    let home = std::env::var("HOME").ok()?;
    Some(
        std::path::PathBuf::from(home)
            .join(".zero_protocol")
            .join("config.toml"),
    )
}

#[cfg(test)]
mod cover_switch_tests {
    use super::*;

    #[test]
    fn switch_values() {
        for on in ["1", "true", "ON", " on "] {
            assert_eq!(parse_switch(on), Some(true), "{on}");
        }
        for off in ["0", "false", "Off"] {
            assert_eq!(parse_switch(off), Some(false), "{off}");
        }
        for other in ["", "2", "yes", "maybe"] {
            assert_eq!(parse_switch(other), None, "{other}");
        }
    }

    #[test]
    fn cover_traffic_defaults_on_and_old_config_files_keep_it_on() {
        let d = ZeroConfig::default();
        assert!(d.link_padding && d.loop_cells);
        let mut old = toml::to_string(&d).unwrap();
        old = old
            .lines()
            .filter(|l| !l.starts_with("link_padding") && !l.starts_with("loop_cells"))
            .collect::<Vec<_>>()
            .join("\n");
        let parsed: ZeroConfig = toml::from_str(&old).unwrap();
        assert!(parsed.link_padding && parsed.loop_cells);
    }

    #[test]
    fn steady_circuits_are_on_at_level_3_until_the_user_says_otherwise() {
        let d = ZeroConfig::default();
        assert_eq!([1, 2, 3].map(|l| d.steady_rate_at(l)), [0, 0, 2]);
        let text = toml::to_string(&d).unwrap();
        assert!(
            !text.contains("steady_rate"),
            "not the user's choice: {text}"
        );
        for rate in [0, 1, 4] {
            let set: ZeroConfig = toml::from_str(&format!("steady_rate = {rate}\n{text}")).unwrap();
            assert_eq!([1, 2, 3].map(|l| set.steady_rate_at(l)), [rate; 3]);
        }
    }

    #[test]
    fn require_v3_survives_being_set_false_in_a_config_file() {
        let cfg = ZeroConfig {
            require_v3: false,
            ..ZeroConfig::default()
        };
        let parsed: ZeroConfig = toml::from_str(&toml::to_string(&cfg).unwrap()).unwrap();
        assert!(
            !parsed.require_v3,
            "the field must still deserialize, so old config files keep loading"
        );
        assert!(
            ZeroConfig::load().require_v3,
            "load() must force require_v3 on whatever the file said"
        );
    }
}
