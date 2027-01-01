// SPDX-License-Identifier: Apache-2.0
//! Serves the Matrix push gateway over HTTP. Configured from the
//! environment; see the README.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use caelum_push::gateway;
use caelum_push::relay::Relay;
use caelum_push::vapid::Vapid;

struct Config {
    /// Where to take pushes from homeservers.
    http: String,
    key: [u8; 32],
    contact: Option<String>,
    allow_local: bool,
}

fn config() -> Result<Config> {
    let var = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let key_file =
        var("CAELUM_PUSH_KEY_FILE").context("set CAELUM_PUSH_KEY_FILE to where the key is kept")?;
    Ok(Config {
        http: var("CAELUM_PUSH_HTTP").unwrap_or_else(|| "127.0.0.1:8091".into()),
        key: key(Path::new(&key_file))?,
        contact: var("CAELUM_PUSH_CONTACT"),
        allow_local: var("CAELUM_PUSH_ALLOW_LOCAL").as_deref() == Some("1"),
    })
}

/// The key that the VAPID key is derived from, made the first time. Losing
/// it loses every subscription: browsers subscribe again when Anemo next
/// starts.
fn key(path: &Path) -> Result<[u8; 32]> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let key = STANDARD
                .decode(text.trim())
                .ok()
                .and_then(|k| <[u8; 32]>::try_from(k).ok());
            key.with_context(|| format!("{} does not hold a 32-byte base64 key", path.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let mut key = [0u8; 32];
            aws_lc_rs::rand::fill(&mut key).map_err(|_| anyhow::anyhow!("no randomness"))?;
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let mut file = options
                .open(path)
                .with_context(|| format!("creating {}", path.display()))?;
            std::io::Write::write_all(&mut file, format!("{}\n", STANDARD.encode(key)).as_bytes())?;
            log::info!("made a new key in {}", path.display());
            Ok(key)
        }
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let config = config()?;
    if config.allow_local {
        log::warn!("pushing to local and plain HTTP endpoints too (CAELUM_PUSH_ALLOW_LOCAL)");
    }
    if config.contact.is_none() {
        log::warn!("Safari takes no pushes until CAELUM_PUSH_CONTACT is set");
    }
    let vapid = Vapid::derive(&config.key, config.contact).context("CAELUM_PUSH_CONTACT")?;
    log::info!("signing pushes with the VAPID key {}", vapid.public_key());
    let relay = Arc::new(Relay::new(config.allow_local, vapid)?);
    let listener = tokio::net::TcpListener::bind(&config.http)
        .await
        .with_context(|| format!("CAELUM_PUSH_HTTP: listening on {}", config.http))?;
    log::info!("Matrix push gateway on http://{}", listener.local_addr()?);
    tokio::select! {
        served = axum::serve(listener, gateway::router(relay)) => served?,
        _ = stopped() => log::info!("stopping"),
    }
    Ok(())
}

/// Resolves when the process is asked to stop.
async fn stopped() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM can be caught");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await.ok();
}
