/// AUTH-05 — Directory URL policy enforcement.
///
/// Allowed:  https://<any host>
///           http://127.0.0.1[:<port>]
///           http://localhost[:<port>]
///           http://[::1][:<port>]
///
/// Rejected: http://<any other host> — insecure remote directory connection.
pub fn validate_directory_url(url: &str) -> Result<(), String> {
    let url = url.trim();
    if url.is_empty() {
        return Err("directory URL must not be empty".to_string());
    }

    if let Some(rest) = url.strip_prefix("https://") {
        if rest.is_empty() || rest.starts_with('/') {
            return Err(format!(
                "malformed https:// directory URL (missing host): {:?}",
                url
            ));
        }
        return Ok(());
    }

    if let Some(rest) = url.strip_prefix("http://") {
        let host = extract_host(rest);
        if is_loopback(host) {
            return Ok(());
        }
        return Err(format!(
            "AUTH-05: directory URL uses plain HTTP with a non-loopback host ({:?}). \
             Use https:// for remote directories, or http://127.0.0.1, http://localhost, \
             or http://[::1] for local development.",
            url
        ));
    }

    Err(format!(
        "directory URL must use https:// or http:// — got: {:?}",
        url
    ))
}

/// Extract the host portion from the part of a URL after the scheme://
/// For IPv6 bracket notation `[::1]:8080` this returns `::1`.
fn extract_host(authority_and_path: &str) -> &str {
    let authority = authority_and_path
        .split('/')
        .next()
        .unwrap_or(authority_and_path);

    if authority.starts_with('[') {
        // IPv6: [::1] or [::1]:8080
        let end = authority.find(']').unwrap_or(authority.len());
        &authority[1..end]
    } else {
        // IPv4 or hostname: strip optional :port
        authority.split(':').next().unwrap_or(authority)
    }
}

fn is_loopback(host: &str) -> bool {
    let lower = host.to_ascii_lowercase();
    lower == "127.0.0.1" || lower == "localhost" || lower == "::1"
}

// ── Unit tests ────────────────────────────────────────────────────────────────

/// Validate an address string for use as a relay's public address.
///
/// Returns `Ok(())` if the address is routable and well-formed, or
/// `Err(reason)` if it should be rejected.
pub fn validate_announce_addr(addr: &str) -> Result<(), &'static str> {
    let sa: std::net::SocketAddr = addr.parse().map_err(|_| "malformed address")?;

    if sa.port() == 0 {
        return Err("port 0 is not valid");
    }

    match sa.ip() {
        std::net::IpAddr::V4(v4) => {
            if v4.is_unspecified() {
                return Err("unspecified address (0.0.0.0)");
            }
            if v4.is_loopback() {
                return Err("loopback address (127.x.x.x)");
            }
            if v4.is_broadcast() {
                return Err("broadcast address");
            }
            if v4.is_multicast() {
                return Err("multicast address");
            }
            if v4.is_link_local() {
                return Err("link-local address (169.254.x.x)");
            }
            // Manual private-range check (no stable std API).
            let o = v4.octets();
            if o[0] == 10
                || (o[0] == 172 && o[1] >= 16 && o[1] <= 31)
                || (o[0] == 192 && o[1] == 168)
            {
                return Err("private address range");
            }
        }
        std::net::IpAddr::V6(v6) => {
            if v6.is_unspecified() {
                return Err("unspecified address (::)");
            }
            if v6.is_loopback() {
                return Err("loopback address (::1)");
            }
            if v6.is_multicast() {
                return Err("multicast address");
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_directory_url;

    #[test]
    fn accepts_https_public() {
        assert!(validate_directory_url("https://dir.example.com/api").is_ok());
    }

    #[test]
    fn accepts_https_ip() {
        assert!(validate_directory_url("https://203.0.113.1:8443").is_ok());
    }

    #[test]
    fn accepts_http_127_0_0_1() {
        assert!(validate_directory_url("http://127.0.0.1:8080").is_ok());
    }

    #[test]
    fn accepts_http_127_0_0_1_no_port() {
        assert!(validate_directory_url("http://127.0.0.1").is_ok());
    }

    #[test]
    fn accepts_http_localhost() {
        assert!(validate_directory_url("http://localhost:8080").is_ok());
    }

    #[test]
    fn accepts_http_localhost_uppercase() {
        assert!(validate_directory_url("http://LOCALHOST:8080").is_ok());
    }

    #[test]
    fn accepts_http_ipv6_loopback() {
        assert!(validate_directory_url("http://[::1]:8080").is_ok());
    }

    #[test]
    fn accepts_http_ipv6_loopback_no_port() {
        assert!(validate_directory_url("http://[::1]").is_ok());
    }

    #[test]
    fn rejects_http_public_ip() {
        let r = validate_directory_url("http://203.0.113.1:8080");
        assert!(r.is_err(), "public HTTP must be rejected");
        assert!(r.unwrap_err().contains("AUTH-05"));
    }

    #[test]
    fn rejects_http_hostname() {
        let r = validate_directory_url("http://dir.example.com");
        assert!(r.is_err());
        assert!(r.unwrap_err().contains("AUTH-05"));
    }

    #[test]
    fn rejects_http_domain_with_port() {
        let r = validate_directory_url("http://internal.corp:8080");
        assert!(r.is_err());
        assert!(r.unwrap_err().contains("AUTH-05"));
    }

    #[test]
    fn rejects_empty_url() {
        assert!(validate_directory_url("").is_err());
    }

    #[test]
    fn rejects_whitespace_only() {
        assert!(validate_directory_url("   ").is_err());
    }

    #[test]
    fn rejects_unknown_scheme() {
        assert!(validate_directory_url("ftp://127.0.0.1").is_err());
    }

    #[test]
    fn rejects_https_missing_host() {
        assert!(validate_directory_url("https://").is_err());
    }

    #[test]
    fn rejects_http_missing_host() {
        let r = validate_directory_url("http://");
        assert!(r.is_err());
    }

    #[test]
    fn rejects_plain_hostname_no_scheme() {
        assert!(validate_directory_url("dir.example.com").is_err());
    }
}
