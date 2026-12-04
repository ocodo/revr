use crate::config::Config;
use std::{
    collections::BTreeSet,
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};
use tempfile::{NamedTempFile, TempDir};

pub fn validate_configuration(config: &Config) -> Result<(), String> {
    validate_tls_paths(config)?;
    ensure_openssl_available()?;

    if let (Some(ca_cert), Some(ca_key)) = (&config.tls.ca_cert, &config.tls.ca_key) {
        validate_ca(ca_cert, ca_key, &config.system.tld)?;
        check_leaf_certificate(config, Some(ca_cert), false)?;
    } else {
        check_leaf_certificate(config, None, false)?;
    }

    Ok(())
}

pub fn prepare_certificate(config: &Config) -> Result<Option<String>, String> {
    let (Some(ca_cert), Some(ca_key)) = (&config.tls.ca_cert, &config.tls.ca_key) else {
        return Ok(None);
    };

    validate_tls_paths(config)?;
    ensure_openssl_available()?;
    validate_ca(ca_cert, ca_key, &config.system.tld)?;

    let refresh_reason = match check_leaf_certificate(config, Some(ca_cert), true) {
        Ok(()) => return Ok(None),
        Err(reason) => reason,
    };

    generate_leaf_certificate(config, ca_cert, ca_key)?;
    check_leaf_certificate(config, Some(ca_cert), true)
        .map_err(|error| format!("Generated TLS certificate failed validation: {error}"))?;

    Ok(Some(refresh_reason))
}

fn ensure_openssl_available() -> Result<(), String> {
    let output = Command::new("openssl")
        .arg("version")
        .output()
        .map_err(|error| format!("OpenSSL is required for TLS certificate checks: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "Cannot query OpenSSL version: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

fn validate_ca(ca_cert: &Path, ca_key: &Path, tld: &str) -> Result<(), String> {
    let basic_constraints = openssl_text(
        Command::new("openssl")
            .arg("x509")
            .arg("-in")
            .arg(ca_cert)
            .args(["-noout", "-ext", "basicConstraints"]),
        "read CA basic constraints",
    )?;
    if !basic_constraints.contains("CA:TRUE") {
        return Err(format!(
            "CA certificate {} must have basicConstraints CA:TRUE",
            ca_cert.display()
        ));
    }

    let key_usage = openssl_text(
        Command::new("openssl")
            .arg("x509")
            .arg("-in")
            .arg(ca_cert)
            .args(["-noout", "-ext", "keyUsage"]),
        "read CA key usage",
    )?;
    let legacy_key_usage = if key_usage.contains("Certificate Sign") {
        false
    } else if key_usage.trim().is_empty() || key_usage.contains("No extensions in certificate") {
        true
    } else {
        return Err(format!(
            "CA certificate {} must allow certificate signing (keyCertSign)",
            ca_cert.display()
        ));
    };

    let subject = openssl_text(
        Command::new("openssl")
            .arg("x509")
            .arg("-in")
            .arg(ca_cert)
            .args(["-noout", "-subject", "-nameopt", "RFC2253"]),
        "read CA subject",
    )?;
    let common_name = subject
        .trim()
        .strip_prefix("subject=")
        .unwrap_or(subject.trim())
        .split(',')
        .find_map(|attribute| attribute.strip_prefix("CN="));
    if !common_name.is_some_and(|common_name| common_name.eq_ignore_ascii_case(tld)) {
        return Err(format!(
            "CA certificate subject CN must match system.tld ({tld})"
        ));
    }

    let validity = openssl(
        Command::new("openssl")
            .arg("x509")
            .arg("-in")
            .arg(ca_cert)
            .args(["-checkend", "0", "-noout"]),
        "check CA certificate validity",
    )?;
    if !validity.status.success() {
        return Err(format!("CA certificate {} has expired", ca_cert.display()));
    }

    let system_trust = openssl(
        Command::new("openssl").arg("verify").arg(ca_cert),
        "check CA installation in the system trust store",
    )?;
    if !system_trust.status.success() {
        return Err(format!(
            "CA certificate {} is not trusted by OpenSSL's system trust store: {}",
            ca_cert.display(),
            String::from_utf8_lossy(&system_trust.stderr).trim()
        ));
    }

    let certificate_key = openssl_text(
        Command::new("openssl")
            .arg("x509")
            .arg("-in")
            .arg(ca_cert)
            .args(["-pubkey", "-noout"]),
        "read CA public key",
    )?;
    let private_key = openssl_text(
        Command::new("openssl")
            .arg("pkey")
            .arg("-in")
            .arg(ca_key)
            .arg("-pubout")
            .stdin(Stdio::inherit())
            .stderr(Stdio::inherit()),
        "read CA private key",
    )?;
    if certificate_key.trim() != private_key.trim() {
        return Err(format!(
            "CA private key {} does not match CA certificate {}",
            ca_key.display(),
            ca_cert.display()
        ));
    }

    if legacy_key_usage {
        eprintln!(
            "Warning (advisory; no immediate action required): legacy-permissive CA acceptance was triggered for {}; this trusted CA has CA:TRUE but no keyUsage extension, so keyCertSign is not explicitly stated. Revr accepts it; consider adding keyCertSign when the CA certificate is next updated.",
            ca_cert.display()
        );
    }

    Ok(())
}

fn check_leaf_certificate(
    config: &Config,
    ca_cert: Option<&Path>,
    require_exact_sans: bool,
) -> Result<(), String> {
    let cert_path = &config.tls.cert;
    let key_path = &config.tls.key;
    if !cert_path.is_file() || !key_path.is_file() {
        return Err(format!(
            "TLS certificate or private key is missing ({}; {})",
            cert_path.display(),
            key_path.display()
        ));
    }

    let validity = openssl(
        Command::new("openssl")
            .arg("x509")
            .arg("-in")
            .arg(cert_path)
            .args(["-checkend", "0", "-noout"]),
        "check TLS certificate validity",
    )?;
    if !validity.status.success() {
        return Err(format!(
            "TLS certificate {} is expired or invalid",
            cert_path.display()
        ));
    }

    let certificate_key = openssl_text(
        Command::new("openssl")
            .arg("x509")
            .arg("-in")
            .arg(cert_path)
            .args(["-pubkey", "-noout"]),
        "read TLS certificate public key",
    )?;
    let private_key = openssl_text(
        Command::new("openssl")
            .arg("pkey")
            .arg("-in")
            .arg(key_path)
            .arg("-pubout"),
        "read TLS private key",
    )?;
    if certificate_key.trim() != private_key.trim() {
        return Err("TLS private key does not match the TLS certificate".to_string());
    }

    let actual_sans = read_dns_sans(cert_path)?;
    let expected_sans = route_sans(config);
    let missing: Vec<_> = expected_sans
        .iter()
        .filter(|hostname| !san_covers_hostname(&actual_sans, hostname))
        .cloned()
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "TLS certificate is missing route SANs: {}",
            missing.join(", ")
        ));
    }
    if require_exact_sans && expected_sans != actual_sans {
        return Err("TLS certificate SANs differ from the configured routes".to_string());
    }

    let system_verification = openssl(
        Command::new("openssl").arg("verify").arg(cert_path),
        "verify TLS certificate with the system trust store",
    )?;
    if !system_verification.status.success() {
        return Err(format!(
            "TLS certificate {} is not trusted by OpenSSL's system trust store: {}",
            cert_path.display(),
            String::from_utf8_lossy(&system_verification.stderr).trim()
        ));
    }

    if let Some(ca_cert) = ca_cert {
        let verification = openssl(
            Command::new("openssl")
                .arg("verify")
                .arg("-CAfile")
                .arg(ca_cert)
                .arg(cert_path),
            "verify TLS certificate against configured CA",
        )?;
        if !verification.status.success() {
            return Err(format!(
                "TLS certificate {} is not signed by configured CA {}",
                cert_path.display(),
                ca_cert.display()
            ));
        }
    }

    Ok(())
}

fn read_dns_sans(cert_path: &Path) -> Result<BTreeSet<String>, String> {
    let output = openssl_text(
        Command::new("openssl")
            .arg("x509")
            .arg("-in")
            .arg(cert_path)
            .args(["-noout", "-ext", "subjectAltName"]),
        "read TLS certificate SANs",
    )?;

    let mut sans = BTreeSet::new();
    for item in output.lines().flat_map(|line| line.split(',')) {
        if let Some(name) = item.trim().strip_prefix("DNS:") {
            sans.insert(name.to_ascii_lowercase());
        }
    }
    Ok(sans)
}

fn route_sans(config: &Config) -> BTreeSet<String> {
    config
        .routes()
        .into_iter()
        .map(|(hostname, _)| hostname.to_ascii_lowercase())
        .collect()
}

fn san_covers_hostname(sans: &BTreeSet<String>, hostname: &str) -> bool {
    if sans.contains(hostname) {
        return true;
    }

    sans.iter().any(|san| {
        let Some(suffix) = san.strip_prefix("*.") else {
            return false;
        };
        let Some(label) = hostname.strip_suffix(&format!(".{suffix}")) else {
            return false;
        };
        !label.is_empty() && !label.contains('.')
    })
}

fn validate_tls_paths(config: &Config) -> Result<(), String> {
    let cert_path = resolved_output_path(&config.tls.cert)?;
    let key_path = resolved_output_path(&config.tls.key)?;
    if cert_path == key_path {
        return Err("TLS certificate and private key resolve to the same path".to_string());
    }

    for ca_path in [&config.tls.ca_cert, &config.tls.ca_key]
        .into_iter()
        .flatten()
    {
        let canonical_ca = fs::canonicalize(ca_path).map_err(|error| {
            format!("Cannot resolve TLS CA path {}: {error}", ca_path.display())
        })?;
        if canonical_ca == cert_path || canonical_ca == key_path {
            return Err(format!(
                "TLS output paths must not overwrite CA files ({})",
                ca_path.display()
            ));
        }
    }

    Ok(())
}

fn resolved_output_path(path: &Path) -> Result<PathBuf, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => fs::canonicalize(path)
            .map_err(|error| format!("Cannot resolve TLS output path {}: {error}", path.display())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let file_name = path
                .file_name()
                .ok_or_else(|| format!("TLS output path {} must name a file", path.display()))?;
            let parent = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let parent = fs::canonicalize(parent).map_err(|error| {
                format!(
                    "Cannot resolve TLS output directory {}: {error}",
                    parent.display()
                )
            })?;
            Ok(parent.join(file_name))
        }
        Err(error) => Err(format!(
            "Cannot inspect TLS output path {}: {error}",
            path.display()
        )),
    }
}

fn generate_leaf_certificate(config: &Config, ca_cert: &Path, ca_key: &Path) -> Result<(), String> {
    ensure_output_path(&config.tls.cert)?;
    ensure_output_path(&config.tls.key)?;

    let temp_dir =
        TempDir::new().map_err(|error| format!("Cannot create TLS temp directory: {error}"))?;
    let temp_ca_cert = temp_dir.path().join("ca.crt");
    let temp_key = temp_dir.path().join("server.key");
    let temp_csr = temp_dir.path().join("server.csr");
    let temp_cert = temp_dir.path().join("server.crt");
    let temp_extensions = temp_dir.path().join("server.ext");
    fs::copy(ca_cert, &temp_ca_cert)
        .map_err(|error| format!("Cannot stage CA certificate: {error}"))?;

    let sans = route_sans(config);
    let common_name = sans.iter().next().ok_or_else(|| {
        "At least one route is required to generate a TLS certificate".to_string()
    })?;
    let mut extensions = String::from(
        "[server_cert]\n\
         basicConstraints=critical,CA:FALSE\n\
         keyUsage=critical,digitalSignature,keyEncipherment\n\
         extendedKeyUsage=serverAuth\n\
         subjectAltName=@alt_names\n\n\
         [alt_names]\n",
    );
    for (index, hostname) in sans.iter().enumerate() {
        extensions.push_str(&format!("DNS.{}={hostname}\n", index + 1));
    }
    fs::write(&temp_extensions, extensions)
        .map_err(|error| format!("Cannot write TLS extensions: {error}"))?;

    let request = openssl(
        Command::new("openssl")
            .arg("req")
            .args(["-new", "-newkey", "rsa:2048", "-nodes", "-sha256"])
            .arg("-keyout")
            .arg(&temp_key)
            .arg("-out")
            .arg(&temp_csr)
            .arg("-subj")
            .arg(format!("/CN={common_name}")),
        "create TLS key and certificate request",
    )?;
    ensure_success(&request, "create TLS key and certificate request")?;

    let signed_certificate = openssl(
        Command::new("openssl")
            .arg("x509")
            .arg("-req")
            .arg("-in")
            .arg(&temp_csr)
            .arg("-CA")
            .arg(&temp_ca_cert)
            .arg("-CAkey")
            .arg(ca_key)
            .stdin(Stdio::inherit())
            .stderr(Stdio::inherit())
            .args(["-CAcreateserial", "-days", "365", "-sha256"])
            .arg("-out")
            .arg(&temp_cert)
            .arg("-extfile")
            .arg(&temp_extensions)
            .args(["-extensions", "server_cert"]),
        "sign TLS certificate",
    )?;
    ensure_success(&signed_certificate, "sign TLS certificate")?;

    persist_file(
        &config.tls.key,
        &fs::read(&temp_key)
            .map_err(|error| format!("Cannot read generated TLS private key: {error}"))?,
    )?;
    persist_file(
        &config.tls.cert,
        &fs::read(&temp_cert)
            .map_err(|error| format!("Cannot read generated TLS certificate: {error}"))?,
    )?;

    Ok(())
}

fn ensure_output_path(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(format!(
            "Refusing to replace symlink TLS output path {}",
            path.display()
        )),
        Ok(metadata) if !metadata.is_file() => Err(format!(
            "TLS output path {} is not a regular file",
            path.display()
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "Cannot inspect TLS output path {}: {error}",
            path.display()
        )),
    }
}

fn persist_file(path: &Path, contents: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut staged = NamedTempFile::new_in(parent)
        .map_err(|error| format!("Cannot stage TLS output {}: {error}", path.display()))?;
    staged
        .write_all(contents)
        .map_err(|error| format!("Cannot write TLS output {}: {error}", path.display()))?;
    staged
        .as_file()
        .sync_all()
        .map_err(|error| format!("Cannot sync TLS output {}: {error}", path.display()))?;
    staged.persist(path).map_err(|error| {
        format!(
            "Cannot replace TLS output {}: {}",
            path.display(),
            error.error
        )
    })?;
    Ok(())
}

fn openssl(command: &mut Command, operation: &str) -> Result<Output, String> {
    command.output().map_err(|error| {
        format!("Cannot run OpenSSL to {operation}; install OpenSSL and check PATH: {error}")
    })
}

fn openssl_text(command: &mut Command, operation: &str) -> Result<String, String> {
    let output = openssl(command, operation)?;
    ensure_success(&output, operation)?;
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn ensure_success(output: &Output, operation: &str) -> Result<(), String> {
    if output.status.success() {
        return Ok(());
    }

    Err(format!(
        "OpenSSL could not {operation}: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{ffi::OsString, sync::Mutex};

    static OPENSSL_TEST_LOCK: Mutex<()> = Mutex::new(());

    struct EnvVarRestore {
        name: &'static str,
        original: Option<OsString>,
    }

    impl EnvVarRestore {
        fn new(name: &'static str) -> Self {
            Self {
                name,
                original: std::env::var_os(name),
            }
        }

        fn set(&self, value: &Path) {
            std::env::set_var(self.name, value);
        }
    }

    impl Drop for EnvVarRestore {
        fn drop(&mut self) {
            if let Some(value) = &self.original {
                std::env::set_var(self.name, value);
            } else {
                std::env::remove_var(self.name);
            }
        }
    }

    fn create_ca(directory: &Path, name: &str, common_name: &str) -> (PathBuf, PathBuf) {
        let key = directory.join(format!("{name}.key"));
        let cert = directory.join(format!("{name}.crt"));

        let key_output = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .arg("-out")
            .arg(&key)
            .output()
            .expect("OpenSSL should generate a test CA key");
        assert!(
            key_output.status.success(),
            "{}",
            String::from_utf8_lossy(&key_output.stderr)
        );

        let cert_output = Command::new("openssl")
            .args(["req", "-x509", "-new", "-key"])
            .arg(&key)
            .args(["-sha256", "-days", "365", "-subj"])
            .arg(format!("/CN={common_name}"))
            .args([
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,keyCertSign,cRLSign",
                "-out",
            ])
            .arg(&cert)
            .output()
            .expect("OpenSSL should create a test CA certificate");
        assert!(
            cert_output.status.success(),
            "{}",
            String::from_utf8_lossy(&cert_output.stderr)
        );

        (cert, key)
    }

    #[test]
    fn startup_generates_and_refreshes_san_leaf_and_test_is_read_only() {
        let _lock = OPENSSL_TEST_LOCK.lock().unwrap();
        let directory = TempDir::new().unwrap();
        let (ca_cert, ca_key) = create_ca(directory.path(), "revr-ca", "hub");
        let (other_ca_cert, _) = create_ca(directory.path(), "other-ca", "other");
        let legacy_ca_cert = directory.path().join("legacy-ca.crt");
        let legacy_ca = Command::new("openssl")
            .args(["req", "-x509", "-new", "-key"])
            .arg(&ca_key)
            .args([
                "-sha256",
                "-days",
                "365",
                "-subj",
                "/CN=hub",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-out",
            ])
            .arg(&legacy_ca_cert)
            .output()
            .expect("OpenSSL should create a legacy CA fixture");
        assert!(
            legacy_ca.status.success(),
            "{}",
            String::from_utf8_lossy(&legacy_ca.stderr)
        );
        let restricted_ca_cert = directory.path().join("restricted-ca.crt");
        let restricted_ca = Command::new("openssl")
            .args(["req", "-x509", "-new", "-key"])
            .arg(&ca_key)
            .args([
                "-sha256",
                "-days",
                "365",
                "-subj",
                "/CN=hub",
                "-addext",
                "basicConstraints=critical,CA:TRUE",
                "-addext",
                "keyUsage=critical,digitalSignature",
                "-out",
            ])
            .arg(&restricted_ca_cert)
            .output()
            .expect("OpenSSL should create a CA with restricted key usage");
        assert!(
            restricted_ca.status.success(),
            "{}",
            String::from_utf8_lossy(&restricted_ca.stderr)
        );
        let error = validate_ca(&restricted_ca_cert, &ca_key, "hub").unwrap_err();
        assert!(error.contains("must allow certificate signing (keyCertSign)"));

        let trust_store = EnvVarRestore::new("SSL_CERT_FILE");
        trust_store.set(&legacy_ca_cert);
        validate_ca(&legacy_ca_cert, &ca_key, "hub").unwrap();
        trust_store.set(&other_ca_cert);

        let config_contents = format!(
            "system:\n  tld: hub\n\
             names:\n  books: 8123\n  music: 8124\n\
             tls:\n  cert: \"{}\"\n  key: \"{}\"\n  ca_cert: \"{}\"\n  ca_key: \"{}\"\n",
            directory.path().join("server.crt").display(),
            directory.path().join("server.key").display(),
            ca_cert.display(),
            ca_key.display()
        );
        let mut config = Config::parse(&config_contents).unwrap();

        config.system.tld = "other".to_string();
        let error = prepare_certificate(&config).unwrap_err();
        assert!(error.contains("CA certificate subject CN must match system.tld"));
        assert!(!config.tls.cert.exists());
        config.system.tld = "hub".to_string();

        let error = validate_configuration(&config).unwrap_err();
        assert!(error.contains("not trusted by OpenSSL's system trust store"));
        assert!(!config.tls.cert.exists());
        assert!(!config.tls.key.exists());

        trust_store.set(&ca_cert);
        let error = validate_configuration(&config).unwrap_err();
        assert!(error.contains("TLS certificate or private key is missing"));
        assert!(!config.tls.cert.exists());
        assert!(!config.tls.key.exists());

        assert!(prepare_certificate(&config).unwrap().is_some());
        validate_configuration(&config).unwrap();
        assert!(prepare_certificate(&config).unwrap().is_none());

        config.names.insert("web".to_string(), 8125);
        assert!(prepare_certificate(&config).unwrap().is_some());
        validate_configuration(&config).unwrap();
    }

    #[test]
    fn wildcard_san_covers_only_one_hostname_label() {
        let sans = BTreeSet::from(["*.hub".to_string()]);

        assert!(san_covers_hostname(&sans, "books.hub"));
        assert!(!san_covers_hostname(&sans, "archive.books.hub"));
        assert!(!san_covers_hostname(&sans, "hub"));
    }
}
