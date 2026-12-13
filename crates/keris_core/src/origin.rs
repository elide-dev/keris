//! Origins as `aud` and `resource` values (section "Status and scope conventions": `aud` is the
//! exact origin of the target service, compared byte for byte).

/// The longest host accepted: a DNS name's limit.
const MAX_HOST_LEN: usize = 253;

/// Whether `value` is an HTTPS origin in its ASCII serialization (RFC 6454 section 6.2): `https://`,
/// a lowercase host, and a port only when it is not 443, with no path (not even `/`), query,
/// fragment or userinfo.
///
/// The host is a DNS name of lowercase letters, digits and hyphens in dot-separated labels of 1 to
/// 63 characters that neither start nor end with a hyphen (an IPv4 address fits this form), or an
/// IPv6 address in brackets. The port has no leading zero and is at most 65535. Because `aud` is
/// compared byte for byte, a value in any other spelling of the same origin, such as an uppercase
/// host or an explicit `:443`, could never match one, so it is refused here instead.
#[must_use]
pub fn is_https_origin(value: &str) -> bool {
  let Some(authority) = value.strip_prefix("https://") else {
    return false;
  };
  let (host, port) = match authority.rsplit_once(':') {
    // A colon inside brackets belongs to an IPv6 address, not a port.
    Some((host, port)) if !port.contains(']') => (host, Some(port)),
    _ => (authority, None),
  };
  host_ok(host) && port.is_none_or(port_ok)
}

fn host_ok(host: &str) -> bool {
  if host.is_empty() || host.len() > MAX_HOST_LEN {
    return false;
  }
  if let Some(inner) = host.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
    return inner.contains(':')
      && inner
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b':' || b == b'.');
  }
  host.split('.').all(|label| {
    !label.is_empty()
      && label.len() <= 63
      && !label.starts_with('-')
      && !label.ends_with('-')
      && label
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
  })
}

fn port_ok(port: &str) -> bool {
  !port.starts_with('0')
    && port.len() <= 5
    && port.bytes().all(|b| b.is_ascii_digit())
    && port.parse::<u16>().is_ok_and(|port| port != 443)
}

#[cfg(test)]
mod tests {
  use super::*;
  // In a JS host, `#[test]` is wasm-bindgen-test's attribute, so the same tests run there.
  #[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
  use wasm_bindgen_test::wasm_bindgen_test as test;

  #[test]
  fn only_serialized_https_origins() {
    for ok in [
      "https://admin.elide.cloud",
      "https://localhost:8443",
      "https://127.0.0.1",
      "https://a-b.c1",
      "https://[::1]",
      "https://[2001:db8::1]:8443",
      "https://x:65535",
    ] {
      assert!(is_https_origin(ok), "{ok}");
    }
    for bad in [
      "",
      "https://",
      "http://admin.elide.cloud",
      "HTTPS://admin.elide.cloud",
      "https://Admin.elide.cloud",
      "https://admin.elide.cloud/",
      "https://admin.elide.cloud/v1",
      "https://admin.elide.cloud?x",
      "https://admin.elide.cloud#x",
      "https://user@admin.elide.cloud",
      "https://admin.elide.cloud:443",
      "https://admin.elide.cloud:",
      "https://admin.elide.cloud:0",
      "https://admin.elide.cloud:08443",
      "https://admin.elide.cloud:65536",
      "https://admin.elide.cloud:+80",
      "https://admin..elide.cloud",
      "https://.elide.cloud",
      "https://admin.elide.cloud.",
      "https://-admin.elide.cloud",
      "https://admin-.elide.cloud",
      "https://adm_in.elide.cloud",
      "https://admin.elide.cloud%2e",
      "https://[::1",
      "https://[]",
      "https://[1.2.3.4]",
      "https://[::G]",
      " https://admin.elide.cloud",
    ] {
      assert!(!is_https_origin(bad), "{bad}");
    }
    let label = "a".repeat(63);
    let long = format!("https://{label}.{label}.{label}.{label}.com");
    assert!(!is_https_origin(&long));
    assert!(!is_https_origin(&format!("https://{}.com", "a".repeat(64))));
  }
}
