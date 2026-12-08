//! sigmaos-whois — WHOIS protocol client (RFC 3912).
//!
//! TCP port-43 query/response, with IANA whois-server referral following
//! (whois.iana.org tells which registry server handles a TLD), plus a
//! referral parser for responses that name their own successor server.

#![forbid(unsafe_code)]

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

pub const IANA_WHOIS: &str = "whois.iana.org";
pub const DEFAULT_PORT: u16 = 43;
pub const MAX_HOPS: usize = 5;

#[derive(Debug)]
pub enum WhoisError {
    Io(io::Error),
    NoReferral,
    TooManyHops,
    Empty,
}
impl fmt::Display for WhoisError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WhoisError::Io(e) => write!(f, "{e}"),
            WhoisError::NoReferral => write!(f, "no whois referral found"),
            WhoisError::TooManyHops => write!(f, "too many referral hops"),
            WhoisError::Empty => write!(f, "empty whois response"),
        }
    }
}
impl std::error::Error for WhoisError {}
impl From<io::Error> for WhoisError {
    fn from(e: io::Error) -> Self {
        WhoisError::Io(e)
    }
}

/// One query/response against a whois server.
fn query_server(
    server: &str,
    query: &str,
    port: u16,
    timeout: Duration,
) -> Result<String, WhoisError> {
    let addr = format!("{server}:{port}")
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| WhoisError::Io(io::Error::new(io::ErrorKind::NotFound, "no addr")))?;
    let mut s = TcpStream::connect_timeout(&addr, timeout)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    s.write_all(query.as_bytes())?;
    s.write_all(b"\r\n")?;
    let mut buf = String::new();
    s.read_to_string(&mut buf)?;
    Ok(buf)
}

/// Extract a referral server from an IANA-style response: lines like
/// "whois:        whois.nic.example" or "refer:        whois.example.".
/// Returns lowercase server name without port.
pub fn parse_referral(text: &str) -> Option<String> {
    for line in text.lines() {
        let l = line.trim();
        // IANA pages prefix the referral with '#'; registries use bare
        // 'whois:'/'refer:' lines.
        let lower = l.trim_start_matches('#').trim().to_ascii_lowercase();
        let val = if let Some(v) = lower.strip_prefix("whois:") {
            v.trim()
        } else if let Some(v) = lower.strip_prefix("refer:") {
            v.trim()
        } else {
            continue;
        };
        let val = val.trim_end_matches('.');
        if val.is_empty() || val.contains(' ') {
            continue;
        }
        // Strip optional :port
        let host = val.split(':').next().unwrap_or(val);
        if host.contains('.') && !host.contains(char::is_whitespace) {
            return Some(host.to_string());
        }
    }
    None
}

/// Does this response look like an IANA TLD referral page (thin registry)?
pub fn is_iana_referral(text: &str, _query_tld: &str) -> bool {
    let t = text.to_ascii_lowercase();
    // IANA thin pages are headed by this banner; a data record that merely
    // mentions whois.iana.org (e.g. Registrar WHOIS Server) must not match.
    t.contains("% IANA WHOIS server")
        || t.contains("domain names in the")
        || (t.contains(
            "
refer:",
        ) || t.starts_with("refer:"))
}

/// Full whois lookup: query `name`, following IANA referrals up to
/// `max_hops`. Returns (final_server, text).
pub fn whois(name: &str, max_hops: usize) -> Result<(String, String), WhoisError> {
    whois_opts(name, None, max_hops, Duration::from_secs(15))
}

/// whois with explicit server override and timeout.
pub fn whois_opts(
    name: &str,
    server: Option<&str>,
    max_hops: usize,
    timeout: Duration,
) -> Result<(String, String), WhoisError> {
    let mut current: String = server.unwrap_or(IANA_WHOIS).to_string();
    let mut hops = 0usize;
    // IANA whois is thin: it only answers TLD queries with a referral. For
    // a multi-label name, first resolve the TLD's registry server.
    if server.is_none() && name.contains('.') {
        let tld = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        if !tld.is_empty() {
            let tld_text = query_server(IANA_WHOIS, &tld, DEFAULT_PORT, timeout)?;
            if let Some(reg) = parse_referral(&tld_text) {
                current = reg;
            }
        }
    }
    loop {
        let text = query_server(&current, name, DEFAULT_PORT, timeout)?;
        if text.trim().is_empty() {
            return Err(WhoisError::Empty);
        }
        let last_text = text;
        let tld = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        if !is_iana_referral(&last_text, &tld) {
            // Not a referral page — this is the authoritative answer.
            return Ok((current, last_text));
        }
        match parse_referral(&last_text) {
            Some(next) if next != current => {
                hops += 1;
                if hops > max_hops {
                    return Err(WhoisError::TooManyHops);
                }
                current = next;
            }
            _ => return Err(WhoisError::NoReferral),
        }
    }
}

/// Split a whois response into key fields (Domain Name, Registrar,
/// Creation Date, Expiry Date, Name Server, Status...).
pub fn parse_fields(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            if !k.is_empty() && !v.is_empty() && k.len() < 40 {
                out.push((k.to_string(), v.to_string()));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn referral_parse_whois_line() {
        let t = "Domain Name: EXAMPLE\nwhois:        whois.example.net\n";
        assert_eq!(parse_referral(t).as_deref(), Some("whois.example.net"));
    }

    #[test]
    fn referral_parse_refer_line() {
        let t = "% IANA WHOIS server\nrefer:        whois.nic.test.\n";
        assert_eq!(parse_referral(t).as_deref(), Some("whois.nic.test"));
    }

    #[test]
    fn no_referral_on_data() {
        let t = "Domain Name: EXAMPLE.COM\nRegistrar: Example Inc\n";
        assert_eq!(parse_referral(t), None);
    }

    #[test]
    fn fields_extracted() {
        let t = "Domain Name: EXAMPLE.COM\nCreation Date: 1995-08-14\n";
        let f = parse_fields(t);
        assert!(f
            .iter()
            .any(|(k, v)| k == "Domain Name" && v == "EXAMPLE.COM"));
    }
}
