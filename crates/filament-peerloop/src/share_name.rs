//! The name a shared port is offered under: `tunlion expose 8096` suggests
//! `jellyfin`, and Enter accepts it. Pure: the facts (what listens on the
//! port, the container that publishes it, the page's title) are gathered by
//! the platform adapters; this decides from them, the same way on every
//! client.
//!
//! Also which listening ports are worth offering as "things you could
//! share", and whether a typed name can be a service name.

/// What is known about one local port.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    pub port: u16,
    /// The listening process's name (`jellyfin`, `python3`, `node`).
    pub process: Option<String>,
    /// The container publishing the port (`docker ps` NAMES).
    pub container: Option<String>,
    /// The `<title>` of the page at `/`, when it answers HTTP.
    pub title: Option<String>,
}

/// Well-known ports of services people share at home and at work. Only
/// ports that mean one thing: 80 or 8080 say nothing about what serves them.
const WELL_KNOWN: &[(u16, &str)] = &[
    (3000, "grafana"),
    (5000, "registry"),
    (5432, "postgres"),
    (3306, "mysql"),
    (6379, "redis"),
    (8096, "jellyfin"),
    (8920, "jellyfin"),
    (32400, "plex"),
    (8123, "home-assistant"),
    (9090, "prometheus"),
    (9100, "node-exporter"),
    (8384, "syncthing"),
    (9000, "portainer"),
    (9443, "portainer"),
    (11434, "ollama"),
    (8888, "jupyter"),
    (7878, "radarr"),
    (8989, "sonarr"),
    (9696, "prowlarr"),
    (8686, "lidarr"),
    (5055, "overseerr"),
    (8081, "pihole"),
    (3001, "uptime-kuma"),
    (2283, "immich"),
    (6767, "bazarr"),
    (4533, "navidrome"),
    (27017, "mongodb"),
    (9200, "elasticsearch"),
    (5601, "kibana"),
    (15672, "rabbitmq"),
    (8086, "influxdb"),
    (1883, "mqtt"),
    (631, "printer"),
];

/// Process names that say nothing about the service: a runtime, a shell, a
/// proxy in front of something else.
const GENERIC_PROCESSES: &[&str] = &[
    "python", "python3", "node", "nodejs", "java", "ruby", "php", "php-fpm", "perl", "dotnet", "deno", "bun", "go",
    "docker-proxy", "docker", "containerd", "rootlessport", "podman", "conmon", "slirp4netns", "nginx", "httpd", "apache2",
    "caddy", "traefik", "haproxy", "envoy", "socat", "ncat", "nc", "sh", "bash", "zsh", "launchd", "svchost",
    "system", "uvicorn", "gunicorn", "beam.smp", "erl",
];

/// Processes that serve the host itself: never offered as something to
/// share (a user can still expose their port by number).
const HOST_PROCESSES: &[&str] = &[
    "sshd", "systemd", "systemd-resolved", "systemd-resolve", "systemd-networkd", "rpcbind", "rpc.statd", "chronyd",
    "ntpd", "avahi-daemon", "cupsd", "dnsmasq", "named", "unbound", "mdnsresponder", "rapportd", "controlcenter",
    "sharingd", "lsass", "wininit", "services", "spoolsv", "tunlion", "tunlion-desktop", "cups-browsed",
    "exim4", "master", "postfix", "smbd", "nmbd", "containerd", "dockerd", "kdeconnectd", "remoted",
];

/// The name `facts` suggest, always a valid service name. In order: the
/// container's name, the page's title, the process's name (unless it is a
/// runtime or a proxy), the well-known port, else `port-<n>`. Pure.
pub fn suggest(facts: &Facts) -> String {
    let container = facts.container.as_deref().and_then(slug);
    let title = facts.title.as_deref().and_then(title_slug);
    let process = facts
        .process
        .as_deref()
        .map(|p| p.trim().trim_end_matches(".exe").to_ascii_lowercase())
        .filter(|p| !GENERIC_PROCESSES.contains(&p.as_str()) && !HOST_PROCESSES.contains(&p.as_str()))
        .and_then(|p| slug(&p));
    let known = WELL_KNOWN.iter().find(|(p, _)| *p == facts.port).map(|(_, n)| n.to_string());
    container.or(title).or(process).or(known).unwrap_or_else(|| format!("port-{}", facts.port))
}

/// Is this listening port worth offering as something to share? Not a
/// port the host serves itself (sshd, the resolver, tunlion). Pure.
pub fn worth_offering(facts: &Facts) -> bool {
    let process = facts.process.as_deref().map(|p| p.trim().trim_end_matches(".exe").to_ascii_lowercase());
    !process.is_some_and(|p| HOST_PROCESSES.contains(&p.as_str())) && ![22, 53, 111, 631, 5353].contains(&facts.port)
}

/// Ports and processes that do not speak HTTP: never sent `GET /` to learn
/// a title (a database or a broker logs a request it cannot parse as an
/// attack).
const NOT_HTTP_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 110, 111, 135, 139, 143, 389, 445, 465, 587, 631, 993, 995, 1433, 1521, 1883, 2049, 2181,
    3306, 3389, 4369, 5353, 5432, 5672, 5900, 6379, 6380, 8883, 9042, 9092, 11211, 25565, 27017, 27018,
];
const NOT_HTTP_PROCESSES: &[&str] = &[
    "redis-server", "redis", "postgres", "postmaster", "mysqld", "mariadbd", "mongod", "memcached", "beam.smp",
    "epmd", "rabbitmq-server", "mosquitto", "java", "sshd", "smbd", "nfsd", "rpcbind", "named", "dnsmasq",
    "unbound", "cupsd", "kafka", "zookeeper", "cassandra", "vncserver", "xrdp",
];

/// May this listener be asked for its page title (`GET /`)? Only one that
/// is not known to speak something else. Pure.
pub fn looks_http(facts: &Facts) -> bool {
    let process = facts.process.as_deref().map(|p| p.trim().trim_end_matches(".exe").to_ascii_lowercase());
    !NOT_HTTP_PORTS.contains(&facts.port) && !process.is_some_and(|p| NOT_HTTP_PROCESSES.contains(&p.as_str()))
}

/// A title as a name: its first words, before a separator (`Jellyfin`,
/// `Grafana - Home` -> `grafana`), at most three words.
fn title_slug(title: &str) -> Option<String> {
    let first = title.split(['|', '-', ':', '\u{2013}', '\u{2014}', '\u{00b7}']).map(str::trim).find(|s| !s.is_empty())?;
    let words: Vec<&str> = first.split_whitespace().take(3).collect();
    let s = slug(&words.join(" "))?;
    // A page that names nothing in particular.
    const BLAND: &[&str] = &["index", "home", "welcome", "login", "sign-in", "untitled", "dashboard", "loading", "redirecting"];
    const BLAND_START: &[&str] = &["index-of", "directory-listing", "welcome-to-nginx", "error", "not-found", "forbidden"];
    (!BLAND.contains(&s.as_str()) && !BLAND_START.iter().any(|b| s.starts_with(b))).then_some(s)
}

/// `Home Assistant` -> `home-assistant`: lower-case, a-z 0-9 and inner
/// hyphens, at most 30 characters, not all digits.
fn slug(s: &str) -> Option<String> {
    let mut out = String::new();
    for c in s.chars() {
        let c = c.to_ascii_lowercase();
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
    }
    let mut out = out.trim_end_matches('-').to_string();
    out.truncate(30);
    let out = out.trim_end_matches('-').to_string();
    (problem(&out).is_none()).then_some(out)
}

/// Why `name` cannot be a service name, in one sentence, or `None`. The rule
/// the names zone serves by (`dns::servable`). Pure.
pub fn problem(name: &str) -> Option<String> {
    let n = crate::dns::canonical(name);
    if n.is_empty() {
        return Some("A service needs a name.".into());
    }
    if !crate::dns::label_ok(&n) {
        return Some(format!("'{name}' cannot be a service name: use a-z, 0-9 and inner hyphens, at most 63 characters."));
    }
    if !crate::dns::servable(&n) {
        return Some(format!("'{name}' cannot be a service name: it is all digits or a name the system keeps."));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(port: u16) -> Facts {
        Facts { port, ..Facts::default() }
    }

    #[test]
    fn the_most_specific_fact_names_the_service() {
        assert_eq!(suggest(&f(8096)), "jellyfin");
        assert_eq!(suggest(&f(8080)), "port-8080");
        assert_eq!(suggest(&Facts { process: Some("python3".into()), ..f(8080) }), "port-8080", "a runtime names nothing");
        assert_eq!(suggest(&Facts { process: Some("Jellyfin.exe".into()), ..f(8080) }), "jellyfin");
        assert_eq!(suggest(&Facts { title: Some("Grafana - Home".into()), process: Some("node".into()), ..f(8080) }), "grafana");
        assert_eq!(suggest(&Facts { title: Some("Home Assistant".into()), ..f(8080) }), "home-assistant");
        assert_eq!(suggest(&Facts { title: Some("Welcome to nginx!".into()), ..f(8080) }), "port-8080");
        assert_eq!(suggest(&Facts { title: Some("Index of /".into()), ..f(8000) }), "port-8000");
        assert_eq!(suggest(&Facts { title: Some("Directory listing for /".into()), ..f(8000) }), "port-8000");
        assert_eq!(suggest(&Facts { title: Some("Error response".into()), ..f(8000) }), "port-8000");
        assert_eq!(
            suggest(&Facts { container: Some("media_jellyfin_1".into()), title: Some("Jellyfin".into()), ..f(8096) }),
            "media-jellyfin-1",
            "the container's name is the owner's own choice"
        );
    }

    #[test]
    fn every_suggestion_is_a_service_name() {
        for t in ["", "  ", "!!!", "12345", "a very long page title that goes on and on and on", "Über Café", "-x-"] {
            let s = suggest(&Facts { title: Some(t.into()), process: Some(t.into()), container: Some(t.into()), ..f(7) });
            assert_eq!(problem(&s), None, "{t:?} -> {s}");
        }
    }

    #[test]
    fn only_a_listener_that_may_speak_http_is_asked_for_a_title() {
        assert!(looks_http(&Facts { process: Some("jellyfin".into()), ..f(8096) }));
        assert!(!looks_http(&f(6379)), "redis");
        assert!(!looks_http(&Facts { process: Some("postgres".into()), ..f(15432) }), "by its process too");
    }

    #[test]
    fn the_host_own_services_are_not_offered() {
        assert!(!worth_offering(&Facts { process: Some("sshd".into()), ..f(2222) }));
        assert!(!worth_offering(&f(22)));
        assert!(!worth_offering(&Facts { process: Some("tunlion".into()), ..f(41641) }));
        assert!(worth_offering(&Facts { process: Some("jellyfin".into()), ..f(8096) }));
    }

    #[test]
    fn a_name_is_refused_in_one_sentence() {
        assert_eq!(problem("jellyfin"), None);
        assert!(problem("Jelly Fin").unwrap().starts_with("'Jelly Fin' cannot be a service name"));
        assert!(problem("b").is_some(), "b is the bare-name sub-label");
        assert!(problem("localhost").is_some());
    }
}
