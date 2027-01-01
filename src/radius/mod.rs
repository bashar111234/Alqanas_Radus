pub mod acct;
pub mod auth;
pub mod coa;
pub mod mschapv2;
pub mod packet;
pub mod watchdog;

use crate::state::AppState;
use anyhow::{Context, Result};
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tracing::{info, warn};

/// Start UDP RADIUS Authentication (1812) and Accounting (1813) servers on already-bound sockets.
pub async fn serve_radius(
    state: Arc<AppState>,
    auth_sock: Arc<UdpSocket>,
    acct_sock: Arc<UdpSocket>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    info!(
        auth = %auth_sock.local_addr()?,
        acct = %acct_sock.local_addr()?,
        "RADIUS UDP listeners started"
    );

    let auth_state = Arc::clone(&state);
    let auth_sock_task = Arc::clone(&auth_sock);
    let mut auth_sd = shutdown_rx.clone();
    let auth_handle = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            tokio::select! {
                res = auth_sock_task.recv_from(&mut buf) => {
                    match res {
                        Ok((n, peer)) => {
                            let st = Arc::clone(&auth_state);
                            let sk = Arc::clone(&auth_sock_task);
                            let raw = buf[..n].to_vec();
                            tokio::spawn(async move {
                                auth::handle_access_request(st, sk, peer, raw).await;
                            });
                        }
                        Err(e) => warn!(error = %e, "RADIUS Auth recv_from error"),
                    }
                }
                _ = auth_sd.changed() => {
                    if *auth_sd.borrow() {
                        break;
                    }
                }
            }
        }
    });

    let acct_state = Arc::clone(&state);
    let acct_sock_task = Arc::clone(&acct_sock);
    let mut acct_sd = shutdown_rx.clone();
    let acct_handle = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            tokio::select! {
                res = acct_sock_task.recv_from(&mut buf) => {
                    match res {
                        Ok((n, peer)) => {
                            let st = Arc::clone(&acct_state);
                            let sk = Arc::clone(&acct_sock_task);
                            let raw = buf[..n].to_vec();
                            tokio::spawn(async move {
                                acct::handle_accounting_request(st, sk, peer, raw).await;
                            });
                        }
                        Err(e) => warn!(error = %e, "RADIUS Acct recv_from error"),
                    }
                }
                _ = acct_sd.changed() => {
                    if *acct_sd.borrow() {
                        break;
                    }
                }
            }
        }
    });

    let _ = shutdown_rx.changed().await;
    let _ = tokio::join!(auth_handle, acct_handle);
    Ok(())
}

pub async fn bind_radius_sockets(auth_addr: &str, acct_addr: &str) -> Result<(Arc<UdpSocket>, Arc<UdpSocket>)> {
    let auth_sock = UdpSocket::bind(auth_addr)
        .await
        .with_context(|| format!("Failed to bind RADIUS Auth UDP socket at {auth_addr}"))?;
    let acct_sock = UdpSocket::bind(acct_addr)
        .await
        .with_context(|| format!("Failed to bind RADIUS Acct UDP socket at {acct_addr}"))?;
    Ok((Arc::new(auth_sock), Arc::new(acct_sock)))
}
