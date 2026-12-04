use serde::Deserialize;
use std::{
    collections::BTreeMap,
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
};

#[derive(Debug, Deserialize)]
pub struct Config {
    pub system: SystemConfig,

    pub names: BTreeMap<String, u16>,

    #[serde(default)]
    pub listen: ListenConfig,

    pub tls: TlsConfig,
}

#[derive(Debug, Deserialize)]
pub struct SystemConfig {
    pub tld: String,
}

#[derive(Debug, Deserialize)]
pub struct ListenConfig {
    #[serde(default = "default_address")]
    pub address: IpAddr,

    #[serde(default = "default_http_port")]
    pub http_port: u16,

    #[serde(default = "default_https_port")]
    pub https_port: u16,

    #[serde(default = "default_https_redirect")]
    pub https_redirect: bool,

    #[serde(default)]
    pub http_whitelist: Vec<String>,

    #[serde(default)]
    pub websocket_whitelist: Vec<String>,
}

impl Default for ListenConfig {
    fn default() -> Self {
        Self {
            address: default_address(),
            http_port: default_http_port(),
            https_port: default_https_port(),
            https_redirect: default_https_redirect(),
            http_whitelist: Vec::new(),
            websocket_whitelist: Vec::new(),
        }
    }
}

fn default_address() -> IpAddr {
    IpAddr::V4(Ipv4Addr::UNSPECIFIED)
}

fn default_http_port() -> u16 {
    80
}

fn default_https_port() -> u16 {
    443
}

fn default_https_redirect() -> bool {
    true
}

impl ListenConfig {
    pub fn http_addr(&self) -> SocketAddr {
        SocketAddr::new(self.address, self.http_port)
    }

    pub fn https_addr(&self) -> SocketAddr {
        SocketAddr::new(self.address, self.https_port)
    }
}

#[derive(Debug, Deserialize)]
pub struct TlsConfig {
    pub cert: PathBuf,
    pub key: PathBuf,

    #[serde(default)]
    pub ca_cert: Option<PathBuf>,

    #[serde(default)]
    pub ca_key: Option<PathBuf>,
}

impl Config {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let contents = fs::read_to_string(path.as_ref())
            .map_err(|error| format!("Cannot read configuration: {error}"))?;

        Self::parse(&contents)
    }

    pub fn parse(contents: &str) -> Result<Self, String> {
        let config: Self = serde_yaml::from_str(contents).map_err(|error| {
            let message = error.to_string();
            if message.contains("missing field `system`") || message.contains("missing field `tld`")
            {
                "TLD not defined in revr.yaml".to_string()
            } else if message.contains("missing field `tls`") {
                "TLS configuration not defined in revr.yaml".to_string()
            } else if message.contains("missing field `cert`") {
                "TLS certificate path not defined in revr.yaml".to_string()
            } else if message.contains("missing field `key`") {
                "TLS private key path not defined in revr.yaml".to_string()
            } else {
                format!("Invalid YAML: {error}")
            }
        })?;

        config.validate()?;
        Ok(config)
    }

    pub fn routes(&self) -> Vec<(String, SocketAddr)> {
        self.names
            .iter()
            .map(|(name, port)| {
                (
                    format!("{}.{}", name.to_ascii_lowercase(), self.system.tld),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), *port),
                )
            })
            .collect()
    }

    fn validate(&self) -> Result<(), String> {
        if !valid_dns_name(&self.system.tld) {
            return Err(format!("Invalid TLD: {}", self.system.tld));
        }

        if self.names.is_empty() {
            return Err("At least one route must be configured".to_string());
        }

        for (name, port) in &self.names {
            if !valid_dns_name(name) {
                return Err(format!("Invalid route name: {name}"));
            }

            if *port == 0 {
                return Err(format!("Invalid upstream port for {name}: 0"));
            }
        }

        for name in &self.listen.http_whitelist {
            if !valid_dns_name(name) {
                return Err(format!("Invalid HTTP whitelist route: {name}"));
            }

            if !self
                .names
                .keys()
                .any(|route| route.eq_ignore_ascii_case(name))
            {
                return Err(format!("HTTP whitelist route is not configured: {name}"));
            }
        }

        for name in &self.listen.websocket_whitelist {
            if !valid_dns_name(name) {
                return Err(format!("Invalid WebSocket whitelist route: {name}"));
            }

            if !self
                .names
                .keys()
                .any(|route| route.eq_ignore_ascii_case(name))
            {
                return Err(format!(
                    "WebSocket whitelist route is not configured: {name}"
                ));
            }
        }

        if self.listen.http_port == 0 {
            return Err("HTTP port cannot be zero".to_string());
        }

        if self.listen.https_port == 0 {
            return Err("HTTPS port cannot be zero".to_string());
        }

        if self.listen.http_port == self.listen.https_port {
            return Err("HTTP and HTTPS ports must be different".to_string());
        }

        if self.tls.cert == self.tls.key {
            return Err("TLS certificate and private key paths must be different".to_string());
        }

        match (&self.tls.ca_cert, &self.tls.ca_key) {
            (Some(_), None) | (None, Some(_)) => {
                return Err("TLS CA certificate and private key must be configured together".into())
            }
            (Some(ca_cert), Some(ca_key)) => {
                if ca_cert == ca_key || ca_cert == &self.tls.cert || ca_cert == &self.tls.key {
                    return Err("TLS CA certificate path must be separate from leaf certificate and key paths".into());
                }

                if ca_key == &self.tls.cert || ca_key == &self.tls.key {
                    return Err("TLS CA private key path must be separate from leaf certificate and key paths".into());
                }
            }
            (None, None) => {}
        }

        Ok(())
    }
}

fn valid_dns_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }

    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_config(listen: &str) -> Result<Config, String> {
        Config::parse(&format!(
            r#"
            system:
              tld: example.com

            names:
              api: 8080
              "gist.gitcodo": 8081

            listen:
            {listen}

            tls:
              cert: cert.pem
              key: key.pem
            "#
        ))
    }

    #[test]
    fn http_whitelist_defaults_to_empty_with_redirect_enabled() {
        let config = parse_config("").unwrap();

        assert!(config.listen.https_redirect);
        assert!(config.listen.http_whitelist.is_empty());
    }

    #[test]
    fn http_whitelist_accepts_configured_route_names() {
        let config = parse_config(r#"  http_whitelist: ["api", "gist.gitcodo"]"#).unwrap();

        assert_eq!(config.listen.http_whitelist, vec!["api", "gist.gitcodo"]);
    }

    #[test]
    fn http_whitelist_rejects_unknown_route_names() {
        let error = parse_config(r#"  http_whitelist: ["missing"]"#).unwrap_err();

        assert!(error.contains("HTTP whitelist route is not configured"));
    }

    #[test]
    fn websocket_whitelist_defaults_to_empty() {
        let config = parse_config("").unwrap();

        assert!(config.listen.websocket_whitelist.is_empty());
    }

    #[test]
    fn websocket_whitelist_accepts_configured_route_names() {
        let config = parse_config(r#"  websocket_whitelist: ["api", "gist.gitcodo"]"#).unwrap();

        assert_eq!(
            config.listen.websocket_whitelist,
            vec!["api", "gist.gitcodo"]
        );
    }

    #[test]
    fn websocket_whitelist_rejects_unknown_route_names() {
        let error = parse_config(r#"  websocket_whitelist: ["missing"]"#).unwrap_err();

        assert!(error.contains("WebSocket whitelist route is not configured"));
    }

    #[test]
    fn example_config_parses_with_both_whitelists() {
        let config = Config::parse(include_str!("../revr.yaml.example")).unwrap();

        assert_eq!(config.listen.http_whitelist, vec!["couchbox"]);
        assert_eq!(config.listen.websocket_whitelist, vec!["couchbox", "music"]);
    }

    #[test]
    fn ca_certificate_requires_its_private_key() {
        let error = Config::parse(
            r#"
system:
  tld: hub
names:
  books: 8080
tls:
  cert: cert.pem
  key: key.pem
  ca_cert: ca.pem
"#,
        )
        .unwrap_err();

        assert!(error.contains("TLS CA certificate and private key must be configured together"));
    }

    #[test]
    fn ca_private_key_requires_its_certificate() {
        let error = Config::parse(
            r#"
system:
  tld: hub
names:
  books: 8080
tls:
  cert: cert.pem
  key: key.pem
  ca_key: ca-key.pem
"#,
        )
        .unwrap_err();

        assert!(error.contains("TLS CA certificate and private key must be configured together"));
    }
}
