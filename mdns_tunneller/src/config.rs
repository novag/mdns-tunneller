/// Services forwarded when none are given: Matter operational and
/// commissionable nodes, and Thread border routers (MeshCoP).
pub fn default_services() -> Vec<String> {
    vec![
        "_matter._tcp.local".into(),
        "_matterc._udp.local".into(),
        "_meshcop._udp.local".into(),
    ]
}

/// Accept `_matter._tcp`, `_matter._tcp.local` or `_matter._tcp.local.`
/// and return the form the packet filter compares against.
pub fn normalize_service(service: &str) -> String {
    let s = service.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.ends_with(".local") {
        s
    } else {
        format!("{s}.local")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_adds_local() {
        assert_eq!(normalize_service("_matter._tcp"), "_matter._tcp.local");
        assert_eq!(
            normalize_service("_matter._tcp.local"),
            "_matter._tcp.local"
        );
        assert_eq!(
            normalize_service(" _Matterc._UDP.local. "),
            "_matterc._udp.local"
        );
    }

    #[test]
    fn defaults_are_normalized() {
        for s in default_services() {
            assert_eq!(normalize_service(&s), s);
        }
    }
}
