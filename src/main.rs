use std::{env, error::Error, path::Path, sync::Arc};

use revr::{
    config::Config,
    proxy::{redirect_router, router, AppState},
};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

#[derive(Debug, PartialEq, Eq)]
enum CliAction {
    Help,
    Version,
    Run {
        config_arg: Option<String>,
        test_config: bool,
    },
}

fn parse_cli_args(args: impl IntoIterator<Item = String>) -> Result<CliAction, String> {
    let mut config_arg = None;
    let mut positional_only = false;
    let mut test_config = false;

    for arg in args {
        if !positional_only {
            match arg.as_str() {
                "-h" | "--help" => return Ok(CliAction::Help),
                "-v" | "--version" => return Ok(CliAction::Version),
                "-t" | "--test" => {
                    test_config = true;
                    continue;
                }
                "--" => {
                    positional_only = true;
                    continue;
                }
                _ if arg.starts_with('-') => return Err(format!("Unknown option: {arg}")),
                _ => {}
            }
        }

        if config_arg.replace(arg).is_some() {
            return Err("Only one configuration file may be specified".to_string());
        }
    }

    Ok(CliAction::Run {
        config_arg,
        test_config,
    })
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let (config_arg, test_config) =
        match parse_cli_args(env::args().skip(1)).map_err(std::io::Error::other)? {
            CliAction::Help => {
                print_help();
                return Ok(());
            }
            CliAction::Version => {
                println!("revr {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            CliAction::Run {
                config_arg,
                test_config,
            } => (config_arg, test_config),
        };

    let config_path = config_arg
        .or_else(|| env::var("REVR_CONFIG").ok())
        .unwrap_or_else(|| "revr.yaml".into());
    let config = Config::load(&config_path).map_err(std::io::Error::other)?;

    rustls::crypto::ring::default_provider()
        .install_default()
        .map_err(|_| std::io::Error::other("Failed to install Rustls ring crypto provider"))?;

    if test_config {
        revr::tls::validate_configuration(&config).map_err(std::io::Error::other)?;
        axum_server::tls_rustls::RustlsConfig::from_pem_file(&config.tls.cert, &config.tls.key)
            .await
            .map_err(|error| {
                std::io::Error::other(format!("Cannot load TLS certificate and key: {error}"))
            })?;
        println!("Configuration {config_path} is valid.");
        return Ok(());
    }

    let certificate_refresh_reason =
        revr::tls::prepare_certificate(&config).map_err(std::io::Error::other)?;

    let log_path = env::var("REVR_LOG").unwrap_or_else(|_| "./revr.log".to_string());

    if let Some(parent) = Path::new(&log_path).parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log_path)?;

    let (file_writer, _guard) = tracing_appender::non_blocking(file);

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));

    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer().with_writer(std::io::stderr))
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(file_writer)
                .with_ansi(false),
        )
        .init();

    if let Some(reason) = certificate_refresh_reason {
        tracing::info!(
            reason = %reason,
            "Generated or refreshed TLS leaf certificate from configured CA"
        );
    }

    let state = Arc::new(AppState::new(&config)?);

    tracing::info!(
        config = %config_path,
        log = %log_path,
        routes = state.routes.len(),
        "Loaded revr configuration"
    );

    for (hostname, upstream) in &state.routes {
        tracing::info!(
            hostname = %hostname,
            upstream = %upstream,
            "Registered virtual host"
        );
    }

    let http_addr = config.listen.http_addr();
    let https_addr = config.listen.https_addr();
    let https_redirect = config.listen.https_redirect;
    let http_whitelist = config
        .listen
        .http_whitelist
        .iter()
        .map(|name| format!("{}.{}", name.to_ascii_lowercase(), config.system.tld))
        .collect();
    let websocket_whitelist: Vec<String> = config
        .listen
        .websocket_whitelist
        .iter()
        .map(|name| format!("{}.{}", name.to_ascii_lowercase(), config.system.tld))
        .collect();
    let http_websocket_whitelist = websocket_whitelist.clone();

    let cert_path = config.tls.cert.clone();
    let key_path = config.tls.key.clone();

    let http_state = state.clone();

    let http_server = async move {
        let http_router = if https_redirect {
            tracing::info!("HTTP requests will redirect to HTTPS");
            redirect_router(
                http_state,
                https_addr.port(),
                http_whitelist,
                http_websocket_whitelist,
            )
        } else {
            tracing::info!("HTTP requests will be proxied directly");
            router(http_state, "http", http_websocket_whitelist)
        };

        tracing::info!(
            address = %http_addr,
            "Starting HTTP listener"
        );

        axum_server::bind(http_addr)
            .serve(http_router.into_make_service_with_connect_info::<std::net::SocketAddr>())
            .await?;

        Ok::<(), Box<dyn Error + Send + Sync>>(())
    };

    let https_state = state.clone();

    let https_server = async move {
        tracing::info!(
            address = %https_addr,
            cert = %cert_path.display(),
            "Starting HTTPS listener"
        );

        let tls_config =
            axum_server::tls_rustls::RustlsConfig::from_pem_file(&cert_path, &key_path)
                .await
                .map_err(|error| {
                    std::io::Error::other(format!("Cannot load TLS certificates: {error}"))
                })?;

        axum_server::bind_rustls(https_addr, tls_config)
            .serve(
                router(https_state, "https", websocket_whitelist)
                    .into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await?;

        Ok::<(), Box<dyn Error + Send + Sync>>(())
    };

    tracing::info!("revr starting");

    tokio::try_join!(http_server, https_server)
        .map_err(|error| std::io::Error::other(error.to_string()))?;

    Ok(())
}

fn print_help() {
    println!(
        "revr {}\n\
         A lightweight hostname-based reverse proxy.\n\
         \n\
         Usage: revr [OPTIONS] [CONFIG]\n\
         \n\
         Arguments:\n\
           [CONFIG]  Configuration file (default: revr.yaml; overridden by REVR_CONFIG)\n\
         \n\
         Options:\n\
           -h, --help     Print help\n\
           -v, --version  Print version\n\
           -t, --test     Test config, TLS/SANs and system trust without listeners or file writes",
        env!("CARGO_PKG_VERSION")
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<CliAction, String> {
        parse_cli_args(args.iter().map(|arg| (*arg).to_string()))
    }

    #[test]
    fn short_and_long_test_options_run_config_test() {
        for flag in ["-t", "--test"] {
            assert_eq!(
                parse(&[flag, "revr.yaml"]),
                Ok(CliAction::Run {
                    config_arg: Some("revr.yaml".to_string()),
                    test_config: true,
                })
            );
        }
    }

    #[test]
    fn test_option_can_follow_configuration_path() {
        assert_eq!(
            parse(&["revr.yaml", "--test"]),
            Ok(CliAction::Run {
                config_arg: Some("revr.yaml".to_string()),
                test_config: true,
            })
        );
    }
}
