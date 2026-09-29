//! Release 9 — Node installation framework.
//! Implements `zero node install --type guard|mix|exit`
#![allow(dead_code)]
#![allow(clippy::should_implement_trait)]

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub const NODE_TOML_PATH: &str = "~/.zero_protocol/node.toml";
pub const SYSTEMD_UNIT_DIR: &str = "/etc/systemd/system";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeRole {
    Guard,
    Mix,
    Exit,
}

impl NodeRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            NodeRole::Guard => "guard",
            NodeRole::Mix => "mix",
            NodeRole::Exit => "exit",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s {
            "guard" => Some(NodeRole::Guard),
            "mix" => Some(NodeRole::Mix),
            "exit" => Some(NodeRole::Exit),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeIdentity {
    pub signing_pk: String, // hex-encoded Ed25519 verifying key
    pub signing_sk: String, // hex-encoded Ed25519 signing key (seed)
    /// Hex-encoded ML-DSA-65 verifying key (1952 B). Empty on pre-dual-sign configs.
    #[serde(default)]
    pub ml_dsa65_pk: String,
    /// Hex-encoded ML-DSA-65 seed (32 B), optionally key_protect-wrapped.
    /// Empty on pre-dual-sign configs.
    #[serde(default)]
    pub ml_dsa65_sk: String,
    pub x25519_pk: String, // hex-encoded X25519 public key
    pub x25519_sk: String, // hex-encoded X25519 secret key
    /// C3-2: hex-encoded ML-KEM-768 encapsulation key (1184 B, public).
    /// Empty on pre-C3-2 configs — the correct-length check gating descriptor
    /// publication (`relay_publish::build_self_descriptor`) treats an empty
    /// value as "not yet generated", never as a zero-filled placeholder key.
    #[serde(default)]
    pub ml_kem_768_pk: String,
    /// C3-2: hex-encoded ML-KEM-768 decapsulation key (2400 B secret),
    /// key_protect-wrapped like `signing_sk`/`ml_dsa65_sk`/`x25519_sk`.
    /// Empty on pre-C3-2 configs.
    #[serde(default)]
    pub ml_kem_768_sk: String,
    pub role: NodeRole,
    pub bind_addr: String,
    pub created_at: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct NodeConfig {
    pub identity: NodeIdentity,
    pub admission_token: Option<String>,
    /// Directory (consensus) URL. Empty when the node was installed without a
    /// network profile — the runtime does not read this field; the service unit's
    /// `--dir` argument is what the node process actually uses.
    pub dir_url: String,
    pub log_level: String,
    /// Externally reachable `ip:port` advertised in the signed descriptor (ADR 0041).
    /// Distinct from `identity.bind_addr`, the local listen address (which may be
    /// `0.0.0.0`). Empty on pre-ADR-0041 configs, meaning "same as bind_addr".
    #[serde(default)]
    pub announce_addr: String,
}

/// F9: wrap a raw secret key with `key_protect::protect` for the on-disk
/// node.toml, the same way runtime node_<port>.key files are wrapped. Falls
/// back to plaintext bytes if no protection mechanism is available (no
/// ZERO_KEY_PASSPHRASE on Unix, DPAPI unavailable) -- matches the existing
/// fallback behavior of the runtime key files rather than failing install.
fn protect_or_plaintext(raw: &[u8; 32]) -> Vec<u8> {
    protect_or_plaintext_bytes(raw)
}

/// Variable-length sibling of `protect_or_plaintext`, for secrets that are
/// not a fixed 32-byte seed (e.g. the 2400 B ML-KEM-768 decapsulation key).
/// Same protect-or-plaintext-with-warning behavior.
fn protect_or_plaintext_bytes(raw: &[u8]) -> Vec<u8> {
    match crate::key_protect::protect(raw) {
        Some(protected) => protected,
        None => {
            eprintln!(
                "[install] WARNING: no key protection available (set ZERO_KEY_PASSPHRASE); \
                 writing node.toml secrets in plaintext"
            );
            raw.to_vec()
        }
    }
}

/// F9: dual-accept decode for a node.toml secret-key hex field. `is_protected`
/// only checks a 4-byte magic prefix, not length, so a genuine protected blob
/// (always >=61 bytes: 4B magic + 1B method + 16B salt + 24B nonce + 16B tag
/// minimum) can never be mistaken for a 32-byte plaintext key by length --
/// but a 32-byte plaintext key could in principle (2^-32 odds) start with the
/// magic bytes. So: always attempt unprotect first, and fall back to treating
/// the decoded bytes as a raw plaintext key on ANY failure (wrong/missing
/// passphrase, not protected, or that vanishing false-positive case) -- this
/// is what lets existing deployed guard/mix1/mix2/exit nodes keep working
/// without re-provisioning.
pub fn decode_node_secret_key_hex(hex_str: &str) -> Option<[u8; 32]> {
    let raw = decode_node_secret_bytes_hex(hex_str)?;
    raw.try_into().ok()
}

/// Variable-length sibling of `decode_node_secret_key_hex`, for secrets that
/// are not a fixed 32-byte seed (e.g. the 2400 B ML-KEM-768 decapsulation
/// key). Same dual-accept (protected-or-plaintext) decode behavior.
pub fn decode_node_secret_bytes_hex(hex_str: &str) -> Option<Vec<u8>> {
    let bytes = hex::decode(hex_str).ok()?;
    if let Some(raw) = crate::key_protect::unprotect(&bytes) {
        return Some(raw);
    }
    Some(bytes)
}

/// ADR 0027 §7 — the relay's real long-term ML-DSA-65 + Ed25519 identity,
/// loaded once from the on-disk `node.toml` this module already writes.
/// Exposes exactly the two seeds the B′ Guard-side bridge needs to produce
/// `guard_sig` over a `GuardBoundIncrement` (`crypto::dual_sign`) and the
/// matching public key for `GuardId`/`DualPublicKey`. Deliberately does not
/// touch or expose X25519/ML-KEM-768 secret material — B′ has no use for
/// them, and ADR 0027 §11/§15 forbid this path from widening into existing
/// V3 authentication.
///
/// Gated identically to `payments_bprime`/`bprime_bridge` themselves (see
/// `main.rs`/`lib.rs` module declarations): a default build without the
/// `payments_bprime` feature never compiles this in, so it can never widen
/// the default relay's runtime behavior.
#[cfg(feature = "payments_bprime")]
pub struct LoadedNodeIdentity {
    pub ml_dsa65_pk: Vec<u8>,
    pub ed25519_pk: [u8; 32],
    ml_dsa65_seed: [u8; crate::crypto::MLDSA65_SEED_LEN],
    ed25519_seed: [u8; 32],
}

#[cfg(feature = "payments_bprime")]
impl LoadedNodeIdentity {
    /// The Guard's dual public key, in the exact shape
    /// `payments_bprime::guard_binding::GuardId` wraps.
    pub fn dual_public_key(&self) -> crate::payments_bprime::identity::DualPublicKey {
        crate::payments_bprime::identity::DualPublicKey {
            ml_dsa65: self.ml_dsa65_pk.clone(),
            ed25519: self.ed25519_pk,
        }
    }

    /// Sign with the relay's real long-term identity — the same dual-sign
    /// primitive `DualKeyPair::sign` uses client-side
    /// (`crate::crypto::dual_sign`), just backed by this relay's actual
    /// on-disk seeds instead of a generated/derived credential.
    pub fn sign(&self, message: &[u8]) -> crate::crypto::DualSignature {
        crate::crypto::dual_sign(&self.ml_dsa65_seed, &self.ed25519_seed, message)
            .expect("relay identity dual_sign must not fail: seeds are always well-formed")
    }
}

/// Load the relay's real identity from `~/.zero_protocol/node.toml` for use
/// by the B′ Guard-side bridge (ADR 0027 §7). Returns `None` (never panics,
/// never fabricates identity material) when `node.toml` is missing,
/// unparseable, predates dual-sign (`ml_dsa65_pk`/`ml_dsa65_sk` empty — see
/// `NodeIdentity`'s own doc), or the key-protect passphrase is wrong/unset
/// for a wrapped secret (`decode_node_secret_key_hex` returns `None` in
/// that case; this function does not fall back to fabricating a key).
///
/// This is a pure read of the file `install_node` already writes — it does
/// not create, rotate, or modify `node.toml`, and it does not touch
/// `signing_pk`/`x25519_*`/`ml_kem_768_*` beyond what's needed to locate the
/// two fields this function actually returns.
#[cfg(feature = "payments_bprime")]
pub fn load_node_identity_for_bprime() -> Option<LoadedNodeIdentity> {
    load_node_identity_for_bprime_from(&config_dir())
}

/// Directory-parameterized form of [`load_node_identity_for_bprime`] — the
/// real entry point calls this with [`config_dir`]; `#[cfg(test)]` call
/// sites pass an isolated temp directory instead of touching
/// `~/.zero_protocol`, mirroring `bprime_bridge.rs`'s own
/// `establish`/`establish_in` split.
#[cfg(feature = "payments_bprime")]
pub fn load_node_identity_for_bprime_from(dir: &std::path::Path) -> Option<LoadedNodeIdentity> {
    let path = dir.join("node.toml");
    let content = std::fs::read_to_string(path).ok()?;
    let cfg: NodeConfig = toml::from_str(&content).ok()?;
    let id = cfg.identity;

    if id.ml_dsa65_pk.is_empty() || id.ml_dsa65_sk.is_empty() {
        return None;
    }

    let ml_dsa65_pk = hex::decode(&id.ml_dsa65_pk).ok()?;
    let ml_dsa65_seed = decode_node_secret_key_hex(&id.ml_dsa65_sk)?;

    let ed25519_pk_vec = hex::decode(&id.signing_pk).ok()?;
    let ed25519_pk: [u8; 32] = ed25519_pk_vec.try_into().ok()?;
    let ed25519_seed = decode_node_secret_key_hex(&id.signing_sk)?;

    Some(LoadedNodeIdentity {
        ml_dsa65_pk,
        ed25519_pk,
        ml_dsa65_seed,
        ed25519_seed,
    })
}

/// Generate a fresh node identity (Ed25519 + ML-DSA-65 + X25519 + ML-KEM-768
/// keypairs — architecture §3.3's admission pipeline names all four).
pub fn generate_identity(role: NodeRole, bind_addr: String) -> NodeIdentity {
    use rand::rngs::OsRng;
    let signing_key = SigningKey::generate(&mut OsRng);
    let signing_pk = signing_key.verifying_key().to_bytes();
    let signing_sk = signing_key.to_bytes();

    // Dual-sign identity: ML-DSA-65 alongside Ed25519 (architecture §5.3).
    let ml = crate::crypto::ml_dsa65_generate_keypair();

    let x25519_sk = x25519_dalek::StaticSecret::random_from_rng(OsRng);
    let x25519_pk = x25519_dalek::PublicKey::from(&x25519_sk);

    // C3-2: post-quantum KEM identity keypair (cryptographically random,
    // fresh per install — never derived from, or replacing, the classical
    // Ed25519/X25519 pair generated above). See crypto::pq_generate_keypair.
    let mut pq = crate::crypto::pq_generate_keypair();
    let ml_kem_768_pk = hex::encode(&pq.ek);
    let ml_kem_768_sk = hex::encode(protect_or_plaintext_bytes(&pq.dk));
    // The raw (unprotected) decapsulation key bytes must not linger in
    // memory once wrapped for storage — CLAUDE.md "zeroize secrets on
    // teardown". `PqKeyPair.dk` is a plain `Vec<u8>`, not a zeroizing
    // wrapper, so this is done explicitly here.
    use zeroize::Zeroize;
    pq.dk.zeroize();

    let created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    NodeIdentity {
        signing_pk: hex::encode(signing_pk),
        signing_sk: hex::encode(protect_or_plaintext(&signing_sk)),
        ml_dsa65_pk: hex::encode(&ml.verifying_key),
        ml_dsa65_sk: hex::encode(protect_or_plaintext(&ml.seed)),
        x25519_pk: hex::encode(x25519_pk.to_bytes()),
        x25519_sk: hex::encode(protect_or_plaintext(&x25519_sk.to_bytes())),
        ml_kem_768_pk,
        ml_kem_768_sk,
        role,
        bind_addr,
        created_at,
    }
}

/// Validate a bind address using the existing validate_announce_addr logic.
///
/// This is the strict, legacy check: the address must be publicly routable. It is
/// still what `install_node` applies when no separate announce address is given.
pub fn validate_bind_addr(addr: &str) -> Result<(), String> {
    crate::zero_dns::validate_announce_addr(addr).map_err(|e| e.to_string())
}

/// Validate a *local listen* address (ADR 0041): any parseable `ip:port` with a
/// non-zero port, including `0.0.0.0`. The externally reachable address is checked
/// separately, with `validate_bind_addr`/`validate_announce_addr`.
pub fn validate_listen_addr(addr: &str) -> Result<(), String> {
    let sa: std::net::SocketAddr = addr.parse().map_err(|_| "malformed address".to_string())?;
    if sa.port() == 0 {
        return Err("port 0 is not valid".to_string());
    }
    Ok(())
}

/// Load `node.toml` from the config directory, if present and parseable.
pub fn load_node_config() -> Option<NodeConfig> {
    let content = std::fs::read_to_string(config_dir().join("node.toml")).ok()?;
    toml::from_str(&content).ok()
}

/// Return the config directory path.
pub fn config_dir() -> PathBuf {
    dirs_next::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".zero_protocol")
}

/// Write node.toml to ~/.zero_protocol/node.toml
pub fn write_node_config(config: &NodeConfig) -> std::io::Result<()> {
    let dir = config_dir();
    std::fs::create_dir_all(&dir)?;
    let path = dir.join("node.toml");
    let toml_str =
        toml::to_string_pretty(config).map_err(|e| std::io::Error::other(e.to_string()))?;
    // node.toml holds the identity secret keys (wrapped by key_protect only when a
    // passphrase/DPAPI is available), so it is created owner-only, atomically.
    crate::enrollment::write_atomic(&path, toml_str.as_bytes(), 0o600)?;
    eprintln!("[install] node config written to {}", path.display());
    Ok(())
}

/// Generate a hardened systemd service unit file content for the node.
pub fn generate_systemd_unit(role: &NodeRole, bind_addr: &str) -> String {
    generate_systemd_unit_with(role, bind_addr, None)
}

/// Like [`generate_systemd_unit`], but with an explicit `--dir <url>` so the service
/// does not fall back to `DEFAULT_DIRECTORY_URL` (`http://127.0.0.1:8080`). The URL
/// must already have passed `validate_directory_url` and contain no whitespace.
pub fn generate_systemd_unit_with(
    role: &NodeRole,
    bind_addr: &str,
    dir_url: Option<&str>,
) -> String {
    let role_str = role.as_str();
    let dir_arg = match dir_url {
        Some(u) if !u.is_empty() => format!(" --dir {u}"),
        _ => String::new(),
    };
    let exe = std::env::current_exe()
        .unwrap_or_else(|_| PathBuf::from("/usr/local/bin/zero"))
        .display()
        .to_string();
    format!(
        "[Unit]\n\
        Description=Zero Protocol {role} node\n\
        After=network-online.target\n\
        Wants=network-online.target\n\
        \n\
        [Service]\n\
        ExecStart={exe} node {bind_addr} --type {role}{dir_arg}\n\
        Restart=on-failure\n\
        RestartSec=5s\n\
        RestartLimitIntervalSec=60s\n\
        StartLimitBurst=5\n\
        TimeoutStopSec=30\n\
        KillMode=mixed\n\
        User=zero\n\
        MemoryMax=512M\n\
        LimitNOFILE=65536\n\
        EnvironmentFile=-/etc/zero_protocol/env\n\
        \n\
        [Install]\n\
        WantedBy=multi-user.target\n",
        role = role_str,
        exe = exe,
        bind_addr = bind_addr,
        dir_arg = dir_arg,
    )
}

/// Enable the systemd service unit so it starts on reboot.
///
/// Runs `systemctl daemon-reload` then `systemctl enable zero-<role>.service`.
/// No-ops on non-Linux. Returns Ok(()) if enable succeeds or is already enabled.
pub fn enable_systemd_unit(_role: &NodeRole) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        let unit_name = format!("zero-{}.service", _role.as_str());

        let reload = std::process::Command::new("systemctl")
            .args(["daemon-reload"])
            .output()
            .map_err(|e| format!("failed to run systemctl daemon-reload: {}", e))?;
        if !reload.status.success() {
            return Err(format!(
                "systemctl daemon-reload failed: {}",
                String::from_utf8_lossy(&reload.stderr)
            ));
        }

        let enable = std::process::Command::new("systemctl")
            .args(["enable", &unit_name])
            .output()
            .map_err(|e| format!("failed to run systemctl enable: {}", e))?;
        if !enable.status.success() {
            return Err(format!(
                "systemctl enable {} failed: {}",
                unit_name,
                String::from_utf8_lossy(&enable.stderr)
            ));
        }

        eprintln!("[install] systemctl enable {} — OK", unit_name);
        return Ok(());
    }

    #[allow(unreachable_code)]
    Ok(())
}

/// Enable timer units (backup, doctor, metrics) so they run on reboot.
fn enable_timer_units() {
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("systemctl")
            .args(["daemon-reload"])
            .output();
        for name in &["backup", "doctor", "metrics"] {
            let unit = format!("zero-{}.timer", name);
            let _ = std::process::Command::new("systemctl")
                .args(["enable", &unit])
                .output();
        }
    }
}

/// Write the systemd unit file. On non-Linux systems returns a "simulated" path
/// (writes to config dir instead of /etc/systemd/system).
pub fn write_systemd_unit(role: &NodeRole, content: &str) -> Result<PathBuf, String> {
    let filename = format!("zero-{}.service", role.as_str());

    #[cfg(target_os = "linux")]
    {
        let path = PathBuf::from(SYSTEMD_UNIT_DIR).join(&filename);
        if let Err(e) = std::fs::write(&path, content) {
            return Err(format!(
                "failed to write systemd unit to {}: {}",
                path.display(),
                e
            ));
        }
        return Ok(path);
    }

    // Non-Linux: write to config dir instead
    #[allow(unreachable_code)]
    {
        let path = config_dir().join(&filename);
        std::fs::write(&path, content).map_err(|e| format!("failed to write unit file: {}", e))?;
        Ok(path)
    }
}

/// Print a formatted installation summary.
pub fn print_install_summary(
    identity: &NodeIdentity,
    config_path: &std::path::Path,
    unit_path: Option<&std::path::Path>,
    service_enabled: bool,
) {
    print_install_summary_with(
        identity,
        &identity.bind_addr,
        config_path,
        unit_path,
        service_enabled,
    )
}

/// Like [`print_install_summary`], showing the announce address when it differs
/// from the local bind address.
pub fn print_install_summary_with(
    identity: &NodeIdentity,
    announce_addr: &str,
    config_path: &std::path::Path,
    unit_path: Option<&std::path::Path>,
    service_enabled: bool,
) {
    println!("\n+--------------------------------------------------------------+");
    println!("|         Zero Protocol Node Installation Complete             |");
    println!("+--------------------------------------------------------------+");
    println!();
    println!("  Role       : {}", identity.role.as_str());
    println!("  Bind       : {}", identity.bind_addr);
    println!(
        "  Ed25519 PK : {}...",
        &identity.signing_pk[..16.min(identity.signing_pk.len())]
    );
    if identity.ml_dsa65_pk.len() >= 16 {
        println!(
            "  ML-DSA-65  : {}... ({} hex chars)",
            &identity.ml_dsa65_pk[..16],
            identity.ml_dsa65_pk.len()
        );
    }
    println!(
        "  X25519 PK  : {}...",
        &identity.x25519_pk[..16.min(identity.x25519_pk.len())]
    );
    if identity.ml_kem_768_pk.len() >= 16 {
        println!(
            "  ML-KEM-768 : {}... ({} hex chars)",
            &identity.ml_kem_768_pk[..16],
            identity.ml_kem_768_pk.len()
        );
    }
    println!("  Config     : {}", config_path.display());
    if let Some(unit) = unit_path {
        let enabled_label = if service_enabled {
            "enabled (starts on reboot)"
        } else {
            "written (not enabled)"
        };
        println!("  SystemD    : {} — {}", unit.display(), enabled_label);
    }
    println!();
    if identity.bind_addr != announce_addr {
        println!(
            "  Announce   : {} (advertised in the descriptor)",
            announce_addr
        );
    }
    println!();
    println!("  Next steps:");
    println!(
        "    1. systemctl start zero-{}.service   -- start the node",
        identity.role.as_str()
    );
    println!(
        "    2. zero node enroll init --role {} --announce <public-ip:port> \\",
        identity.role.as_str()
    );
    println!("         --network <profile.toml> --roots-fingerprint <hex>   -- request admission");
    println!("    3. zero node enroll status      -- shows ACTIVE once the node is in the verified consensus");
    if !service_enabled {
        println!(
            "    NOTE: run 'systemctl enable zero-{}.service' to enable on reboot",
            identity.role.as_str()
        );
    }
    println!();
}

// ── Systemd Timer Units (R15-4) ───────────────────────────────────────────────

/// Generate a daily backup timer + service unit pair.
///
/// Returns `(timer_unit_content, service_unit_content)`.
pub fn generate_backup_timer() -> (String, String) {
    let exe = std::env::current_exe()
        .unwrap_or_else(|_| PathBuf::from("/usr/local/bin/zero"))
        .display()
        .to_string();
    let timer = "[Unit]\n\
        Description=Zero Protocol daily backup\n\
        \n\
        [Timer]\n\
        OnCalendar=daily\n\
        Persistent=true\n\
        \n\
        [Install]\n\
        WantedBy=timers.target\n"
        .to_string();
    let service = format!(
        "[Unit]\n\
        Description=Zero Protocol backup (oneshot)\n\
        \n\
        [Service]\n\
        Type=oneshot\n\
        ExecStart={exe} backup\n",
        exe = exe,
    );
    (timer, service)
}

/// Generate an hourly doctor-check timer + service unit pair.
pub fn generate_doctor_timer() -> (String, String) {
    let exe = std::env::current_exe()
        .unwrap_or_else(|_| PathBuf::from("/usr/local/bin/zero"))
        .display()
        .to_string();
    let timer = "[Unit]\n\
        Description=Zero Protocol hourly health check\n\
        \n\
        [Timer]\n\
        OnCalendar=hourly\n\
        Persistent=true\n\
        \n\
        [Install]\n\
        WantedBy=timers.target\n"
        .to_string();
    let service = format!(
        "[Unit]\n\
        Description=Zero Protocol doctor (oneshot)\n\
        \n\
        [Service]\n\
        Type=oneshot\n\
        ExecStart={exe} doctor\n",
        exe = exe,
    );
    (timer, service)
}

/// Generate a 15-minute metrics timer + service unit pair.
pub fn generate_metrics_timer() -> (String, String) {
    let exe = std::env::current_exe()
        .unwrap_or_else(|_| PathBuf::from("/usr/local/bin/zero"))
        .display()
        .to_string();
    let timer = "[Unit]\n\
        Description=Zero Protocol metrics collection\n\
        \n\
        [Timer]\n\
        OnCalendar=*:0/15\n\
        Persistent=true\n\
        \n\
        [Install]\n\
        WantedBy=timers.target\n"
        .to_string();
    let service = format!(
        "[Unit]\n\
        Description=Zero Protocol metrics (oneshot)\n\
        \n\
        [Service]\n\
        Type=oneshot\n\
        ExecStart={exe} metrics\n",
        exe = exe,
    );
    (timer, service)
}

/// Write a timer + service unit pair to disk.
///
/// On Linux: writes to `SYSTEMD_UNIT_DIR/zero-<name>.timer` and `.service`.
/// On other platforms: writes to `config_dir()` (same pattern as write_systemd_unit).
///
/// Returns the path of the timer file.
pub fn write_timer_units(name: &str, timer: &str, service: &str) -> Result<PathBuf, String> {
    let timer_filename = format!("zero-{}.timer", name);
    let service_filename = format!("zero-{}.service", name);

    #[cfg(target_os = "linux")]
    {
        let timer_path = PathBuf::from(SYSTEMD_UNIT_DIR).join(&timer_filename);
        let service_path = PathBuf::from(SYSTEMD_UNIT_DIR).join(&service_filename);
        std::fs::write(&timer_path, timer)
            .map_err(|e| format!("failed to write timer unit: {}", e))?;
        std::fs::write(&service_path, service)
            .map_err(|e| format!("failed to write service unit: {}", e))?;
        return Ok(timer_path);
    }

    #[allow(unreachable_code)]
    {
        let timer_path = config_dir().join(&timer_filename);
        let service_path = config_dir().join(&service_filename);
        std::fs::write(&timer_path, timer)
            .map_err(|e| format!("failed to write timer unit: {}", e))?;
        std::fs::write(&service_path, service)
            .map_err(|e| format!("failed to write service unit: {}", e))?;
        Ok(timer_path)
    }
}

/// Inputs to [`install_node_with`] (ADR 0041).
#[derive(Debug, Clone, Default)]
pub struct InstallOptions {
    /// Local listen address. May be `0.0.0.0:<port>`.
    pub bind_addr: String,
    /// Externally reachable `ip:port` advertised in the signed descriptor. When
    /// `None`, the bind address is used and must itself be publicly routable —
    /// exactly the pre-ADR-0041 behaviour of [`install_node`].
    pub announce_addr: Option<String>,
    /// Directory URL written into the service unit as `--dir` (and into
    /// `node.toml`). Must pass `validate_directory_url`.
    pub dir_url: Option<String>,
    /// Write and enable the systemd unit and timers. `false` for containers,
    /// non-systemd hosts and tests.
    pub write_service: bool,
}

/// Validate the address pair and return the announce address to advertise.
pub fn resolve_announce_addr(
    bind_addr: &str,
    announce_addr: Option<&str>,
) -> Result<String, String> {
    match announce_addr {
        Some(announce) => {
            validate_listen_addr(bind_addr)
                .map_err(|e| format!("invalid bind address '{}': {}", bind_addr, e))?;
            validate_bind_addr(announce)
                .map_err(|e| format!("invalid announce address '{}': {}", announce, e))?;
            Ok(announce.to_string())
        }
        None => {
            validate_bind_addr(bind_addr).map_err(|e| {
                format!(
                    "invalid bind address '{}': {} — if this is a local listen address, \
                     pass the public address with --announce <ip:port>",
                    bind_addr, e
                )
            })?;
            Ok(bind_addr.to_string())
        }
    }
}

/// Validate a `--dir` value destined for a service unit: valid directory URL,
/// no whitespace/control characters (it is interpolated into `ExecStart=`).
pub fn validate_unit_dir_url(url: &str) -> Result<(), String> {
    crate::url_validation::validate_directory_url(url)?;
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("directory URL must not contain whitespace or control characters".to_string());
    }
    Ok(())
}

/// Top-level install workflow. Returns (identity, config_path).
pub fn install_node(role: NodeRole, bind_addr: &str) -> Result<(NodeIdentity, PathBuf), String> {
    install_node_with(
        role,
        &InstallOptions {
            bind_addr: bind_addr.to_string(),
            announce_addr: None,
            dir_url: None,
            write_service: true,
        },
    )
}

/// Install workflow with a separate announce address and directory URL.
pub fn install_node_with(
    role: NodeRole,
    opts: &InstallOptions,
) -> Result<(NodeIdentity, PathBuf), String> {
    let bind_addr = opts.bind_addr.as_str();
    // 1. Validate the listen / announce pair
    let announce = resolve_announce_addr(bind_addr, opts.announce_addr.as_deref())?;
    if let Some(dir) = opts.dir_url.as_deref() {
        validate_unit_dir_url(dir).map_err(|e| format!("invalid directory URL: {e}"))?;
    }

    // 2. Generate identity
    let identity = generate_identity(role.clone(), bind_addr.to_string());

    // 3. Build config
    let config = NodeConfig {
        identity: NodeIdentity {
            signing_pk: identity.signing_pk.clone(),
            signing_sk: identity.signing_sk.clone(),
            ml_dsa65_pk: identity.ml_dsa65_pk.clone(),
            ml_dsa65_sk: identity.ml_dsa65_sk.clone(),
            x25519_pk: identity.x25519_pk.clone(),
            x25519_sk: identity.x25519_sk.clone(),
            ml_kem_768_pk: identity.ml_kem_768_pk.clone(),
            ml_kem_768_sk: identity.ml_kem_768_sk.clone(),
            role: role.clone(),
            bind_addr: bind_addr.to_string(),
            created_at: identity.created_at,
        },
        admission_token: None,
        dir_url: opts.dir_url.clone().unwrap_or_default(),
        log_level: "info".to_string(),
        announce_addr: announce.clone(),
    };

    // 4. Write config
    write_node_config(&config).map_err(|e| format!("failed to write node config: {}", e))?;

    let config_path = config_dir().join("node.toml");

    let mut unit_path = None;
    let mut service_enabled = false;
    if opts.write_service {
        // 5. Generate and write systemd unit
        let unit_content = generate_systemd_unit_with(&role, bind_addr, opts.dir_url.as_deref());
        unit_path = write_systemd_unit(&role, &unit_content).ok();

        // 6. Enable the service unit so it starts on reboot (best-effort)
        service_enabled = enable_systemd_unit(&role).is_ok();

        // 7. Write timer units (best-effort — ignore errors so install succeeds on non-Linux)
        let (backup_timer, backup_svc) = generate_backup_timer();
        let _ = write_timer_units("backup", &backup_timer, &backup_svc);
        let (doctor_timer, doctor_svc) = generate_doctor_timer();
        let _ = write_timer_units("doctor", &doctor_timer, &doctor_svc);
        let (metrics_timer, metrics_svc) = generate_metrics_timer();
        let _ = write_timer_units("metrics", &metrics_timer, &metrics_svc);
        enable_timer_units();
    }

    // 8. Build, dual-sign, and persist this relay's real self-descriptor
    // (architecture §3.3: "...publish descriptor to DirAuths + DHT").
    // The descriptor advertises the ANNOUNCE address, never the local bind.
    // Best-effort here: the classical identity above is already valid; the
    // enrollment flow (`ops/enrollment.rs`) rebuilds it strictly and fails hard.
    match crate::relay_publish::build_self_descriptor_for(&identity, &announce) {
        Ok(desc) => match crate::relay_publish::write_self_descriptor(&desc) {
            Ok(path) => {
                println!(
                    "  Descriptor : {} (ml_kem_768 {}...)",
                    path.display(),
                    &desc.onion_keys.ml_kem_768[..16.min(desc.onion_keys.ml_kem_768.len())]
                );
            }
            Err(e) => {
                eprintln!("[install] WARNING: could not write self-descriptor: {e}");
            }
        },
        Err(e) => {
            eprintln!("[install] WARNING: could not build self-descriptor: {e}");
        }
    }

    // 9. Print summary
    print_install_summary_with(
        &identity,
        &announce,
        &config_path,
        unit_path.as_deref(),
        service_enabled,
    );

    Ok((identity, config_path))
}

/// Offline node self-registration validation.
///
/// Checks that the node has a valid identity (node.toml) and passes admission
/// configuration. Returns `NodeRegistrationStatus` without making any network calls.
pub fn register_node_offline_check() -> crate::bootstrap_registry::NodeRegistrationStatus {
    let dir = config_dir();
    let node_toml = dir.join("node.toml");

    // 1. Identity check
    let identity_valid = if node_toml.exists() {
        match std::fs::read_to_string(&node_toml) {
            Ok(s) => toml::from_str::<NodeConfig>(&s).is_ok(),
            Err(_) => false,
        }
    } else {
        false
    };

    if !identity_valid {
        return crate::bootstrap_registry::NodeRegistrationStatus::fail(
            "node.toml missing or corrupt — run: zero node install",
        );
    }

    // 2. Admission check (not required but noted)
    let admission_cfg = crate::admission::AdmissionConfig::load();
    let admission_valid = !admission_cfg.enabled || !admission_cfg.allowed_tokens.is_empty();

    if !admission_valid {
        return crate::bootstrap_registry::NodeRegistrationStatus {
            success: false,
            identity_valid: true,
            admission_valid: false,
            detail: "admission is enabled but no tokens configured — run: zero admission add"
                .to_string(),
        };
    }

    crate::bootstrap_registry::NodeRegistrationStatus::ok(
        "identity valid, admission configured — ready to register",
    )
}

// =====================================================================
// ADR 0027 §7 — B′ Guard identity loading tests. Isolated temp
// directories only (never `~/.zero_protocol`), mirroring
// `bprime_bridge/tests.rs`'s own `temp_dir` pattern.
// =====================================================================
#[cfg(all(test, feature = "payments_bprime"))]
mod bprime_identity_tests {
    use super::*;

    fn temp_config_dir(label: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "node_install_bprime_test_{label}_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_test_node_config(dir: &std::path::Path, role: NodeRole) {
        let identity = generate_identity(role, "127.0.0.1:9001".to_string());
        let cfg = NodeConfig {
            identity,
            admission_token: None,
            dir_url: String::new(),
            log_level: "info".to_string(),
            announce_addr: String::new(),
        };
        let toml_str = toml::to_string_pretty(&cfg).unwrap();
        std::fs::write(dir.join("node.toml"), toml_str).unwrap();
    }

    #[test]
    fn load_identity_missing_file_returns_none() {
        let dir = temp_config_dir("missing");
        assert!(load_node_identity_for_bprime_from(&dir).is_none());
    }

    #[test]
    fn load_identity_roundtrips_real_generated_identity() {
        let dir = temp_config_dir("roundtrip");
        write_test_node_config(&dir, NodeRole::Guard);
        let loaded =
            load_node_identity_for_bprime_from(&dir).expect("real dual-sign identity must load");
        assert_eq!(loaded.ml_dsa65_pk.len(), crate::crypto::MLDSA65_PK_LEN);
    }

    // --- Phase 12 item 15: Guard signature generation ---
    #[test]
    fn guard_signs_with_real_relay_identity_and_verifies() {
        let dir = temp_config_dir("sign");
        write_test_node_config(&dir, NodeRole::Guard);
        let loaded = load_node_identity_for_bprime_from(&dir).unwrap();

        let msg = b"adr-0027-guard-signature-test-message";
        let sig = loaded.sign(msg);
        assert!(crate::payments_bprime::identity::verify(
            &loaded.dual_public_key(),
            msg,
            &sig
        ));

        // Wrong message must not verify — sanity that this isn't a
        // no-op/always-true stub.
        assert!(!crate::payments_bprime::identity::verify(
            &loaded.dual_public_key(),
            b"a different message entirely",
            &sig
        ));
    }

    // --- Phase 12 item 16: wrong Guard rejection ---
    #[test]
    fn signature_from_one_guard_identity_does_not_verify_against_another() {
        let dir_a = temp_config_dir("guard_a");
        let dir_b = temp_config_dir("guard_b");
        write_test_node_config(&dir_a, NodeRole::Guard);
        write_test_node_config(&dir_b, NodeRole::Guard);
        let a = load_node_identity_for_bprime_from(&dir_a).unwrap();
        let b = load_node_identity_for_bprime_from(&dir_b).unwrap();
        assert_ne!(a.dual_public_key(), b.dual_public_key());

        let msg = b"binding message covering guard+client+value+epoch+nonce";
        let sig_a = a.sign(msg);
        assert!(
            !crate::payments_bprime::identity::verify(&b.dual_public_key(), msg, &sig_a),
            "Guard A's signature must not verify against Guard B's identity"
        );
    }
}
