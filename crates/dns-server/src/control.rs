//! Control socket service backed by the query pipeline.
//!
//! The service reads counters, asks the existing shutdown token to cancel, and
//! re-reads the daemon's own configuration file. It has no command that
//! executes code and no command that takes a filesystem path: a reload can only
//! read the file the daemon was started with.

use std::path::PathBuf;
use std::process;
use std::sync::Arc;
use std::time::Instant;

use dns_config::RemoteControlConfig;
use dns_control::{
    ControlError, ControlService, PROTOCOL_VERSION, ReloadFuture, Server, StatsSnapshot,
    StatusInfo, TransportCounts,
};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::pipeline::{PipelineHandle, PipelineStats};
use crate::reload::Reloader;

/// Prefer the version injected by container builds, matching the daemon.
const VERSION: &str = match option_env!("DNS_RS_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};

struct Service {
    pipeline: PipelineHandle,
    reloader: Option<Reloader>,
    shutdown: CancellationToken,
    started: Instant,
}

impl ControlService for Service {
    fn status(&self) -> StatusInfo {
        StatusInfo {
            version: VERSION.to_owned(),
            pid: process::id(),
            uptime_secs: self.started.elapsed().as_secs(),
            protocol: PROTOCOL_VERSION,
        }
    }

    fn stats(&self) -> StatsSnapshot {
        snapshot(self.pipeline.stats())
    }

    fn prometheus(&self) -> String {
        self.pipeline.stats().render_prometheus()
    }

    fn reload(&self) -> ReloadFuture<'_> {
        Box::pin(async move {
            let Some(reloader) = &self.reloader else {
                return Err(
                    "configuration reload is disabled; the daemon was not started with a \
                     configuration file"
                        .to_owned(),
                );
            };
            reloader.reload().await.map_err(|error| error.to_string())
        })
    }

    fn stop(&self) {
        info!("control socket requested shutdown");
        self.shutdown.cancel();
    }
}

fn snapshot(stats: PipelineStats) -> StatsSnapshot {
    StatsSnapshot {
        cache_hits: stats.cache.hits,
        cache_misses: stats.cache.misses,
        cache_stale_hits: stats.cache.stale_hits,
        cache_entries: stats.cache_entries,
        prefetches: stats.prefetches,
        coalesce_leaders: stats.coalesce.leaders,
        coalesce_followers: stats.coalesce.followers,
        coalesce_abandoned: stats.coalesce.abandoned,
        queries_total: stats.queries.queries_total,
        queries_by_transport: TransportCounts {
            udp: stats.queries.by_transport.udp,
            tcp: stats.queries.by_transport.tcp,
            tls: stats.queries.by_transport.tls,
            https: stats.queries.by_transport.https,
        },
        responses_total: stats.queries.responses_total,
        responses_by_rcode: stats.queries.by_rcode,
        responses_truncated: stats.queries.truncated,
        responses_ede: stats.queries.ede,
        responses_ad: stats.queries.ad,
        dnssec_secure: stats.queries.dnssec_secure,
        dnssec_insecure: stats.queries.dnssec_insecure,
        dnssec_bogus: stats.queries.dnssec_bogus,
        upstreams: stats.upstreams,
        upstreams_omitted: stats.upstreams_omitted,
    }
}

/// Bind every configured control socket and serve it until shutdown.
///
/// All paths are bound before any server task starts, so one bad path fails
/// startup without leaving a partially active control channel. The bound paths
/// are returned so the caller can hand them to the target user before dropping
/// privileges.
///
/// `owner_uid` is the account the daemon will drop to, when it drops at all.
/// Peers are authorized against it from the start, because the socket is
/// bound with the starting (possibly root) UID but used after the drop.
pub(crate) fn start(
    config: &RemoteControlConfig,
    pipeline: PipelineHandle,
    reloader: Option<Reloader>,
    shutdown: &CancellationToken,
    owner_uid: Option<u32>,
) -> Result<Vec<PathBuf>, ControlError> {
    let mut servers = Vec::with_capacity(config.interfaces.len());
    for path in &config.interfaces {
        let server = match owner_uid {
            Some(owner) => Server::bind_with_owner(path, owner),
            None => Server::bind(path),
        }?;
        servers.push((path.clone(), server));
    }
    let paths = servers
        .iter()
        .map(|(path, _)| path.clone())
        .collect::<Vec<_>>();

    let service = Arc::new(Service {
        pipeline,
        reloader,
        shutdown: shutdown.clone(),
        started: Instant::now(),
    });
    for (path, server) in servers {
        info!(path = %path.display(), "control socket listening");
        let service = Arc::clone(&service);
        let shutdown = shutdown.clone();
        tokio::spawn(async move {
            if let Err(error) = server.run(service, shutdown).await {
                warn!(path = %path.display(), %error, "control socket stopped with an error");
            }
        });
    }
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use dns_cache::{CacheStats, CoalesceStats};
    use dns_config::{Config, RemoteControlConfig};
    use dns_control::{ControlError, ControlService, TransportCounts, UpstreamStats};
    use dns_proto::{Message, RData, RecordType, ResponseCode};
    use dns_testutil::query_bytes;
    use tempfile::TempDir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;
    use tokio_util::sync::CancellationToken;

    use super::{PipelineStats, Service, VERSION, snapshot, start};
    use crate::pipeline::{PipelineHandle, QueryStats, Transport};
    use crate::reload::Reloader;

    fn client() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 1234)
    }

    fn pipeline() -> PipelineHandle {
        let config = Config {
            local_data: vec!["control.test. 60 IN A 192.0.2.1".to_owned()],
            ..Config::default()
        };
        config.validate().expect("valid config");
        PipelineHandle::new(Arc::new(config))
    }

    fn service(
        pipeline: PipelineHandle,
        reloader: Option<Reloader>,
        shutdown: CancellationToken,
    ) -> Service {
        Service {
            pipeline,
            reloader,
            shutdown,
            started: Instant::now() - Duration::from_secs(3),
        }
    }

    fn config_text(address: &str) -> String {
        format!(
            "local_data = [\"control.test. 60 IN A {address}\"]\n\
             \n\
             [server]\n\
             interfaces = [\"127.0.0.1@5353\"]\n\
             dnssec_validation = false\n"
        )
    }

    async fn answer(pipeline: &PipelineHandle) -> Ipv4Addr {
        let response = pipeline
            .handle_with_cancel(
                &query_bytes("control.test.", RecordType::A),
                client(),
                Transport::Udp,
                CancellationToken::new(),
            )
            .await
            .expect("response");
        let message = Message::from_vec(&response).expect("decode");
        assert_eq!(message.metadata.response_code, ResponseCode::NoError);
        match &message.answers.first().expect("answer").data {
            RData::A(address) => address.0,
            other => panic!("unexpected record: {other:?}"),
        }
    }

    /// Tempdirs inherit the process umask; force owner-only mode so the control
    /// socket passes the parent-directory ownership checks.
    fn secure_tempdir() -> TempDir {
        let directory = tempfile::tempdir().expect("tempdir");
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
            .expect("secure tempdir");
        directory
    }

    async fn exchange(path: &Path, request: &str) -> String {
        tokio::time::timeout(Duration::from_secs(2), exchange_inner(path, request))
            .await
            .expect("control exchange timed out")
    }

    async fn exchange_inner(path: &Path, request: &str) -> String {
        let mut stream = UnixStream::connect(path).await.expect("connect");
        stream
            .write_all(request.as_bytes())
            .await
            .expect("write request");
        stream.shutdown().await.expect("shutdown write");
        let mut response = String::new();
        stream.read_to_string(&mut response).await.expect("read");
        response
    }

    async fn wait_for_removal(paths: &[PathBuf]) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while paths.iter().any(|path| path.exists()) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("control sockets removed on shutdown");
    }

    #[test]
    fn maps_pipeline_counters_without_losing_fields() {
        let stats = PipelineStats {
            cache: CacheStats {
                hits: 1,
                misses: 2,
                stale_hits: 3,
            },
            cache_entries: 4,
            prefetches: 5,
            coalesce: CoalesceStats {
                leaders: 6,
                followers: 7,
                abandoned: 8,
            },
            queries: QueryStats {
                queries_total: 9,
                by_transport: TransportCounts {
                    udp: 10,
                    tcp: 11,
                    tls: 12,
                    https: 13,
                },
                responses_total: 14,
                by_rcode: [15; 16],
                truncated: 16,
                ede: 17,
                ad: 18,
                dnssec_secure: 19,
                dnssec_insecure: 20,
                dnssec_bogus: 21,
            },
            upstreams: vec![UpstreamStats {
                address: "192.0.2.1:53".to_owned(),
                rtt_ms: 22,
                timeouts: 23,
                failures: 24,
                lame: false,
                backed_off: true,
                caps_ok: true,
            }],
            upstreams_omitted: 25,
        };
        let mapped = snapshot(stats);
        assert_eq!(mapped.queries_total, 9);
        assert_eq!(
            mapped.queries_by_transport,
            TransportCounts {
                udp: 10,
                tcp: 11,
                tls: 12,
                https: 13,
            }
        );
        assert_eq!(mapped.responses_total, 14);
        assert_eq!(mapped.responses_by_rcode, [15; 16]);
        assert_eq!(mapped.responses_truncated, 16);
        assert_eq!(mapped.responses_ede, 17);
        assert_eq!(mapped.responses_ad, 18);
        assert_eq!(mapped.dnssec_secure, 19);
        assert_eq!(mapped.dnssec_insecure, 20);
        assert_eq!(mapped.dnssec_bogus, 21);
        assert_eq!(mapped.upstreams.len(), 1);
        assert_eq!(mapped.upstreams[0].rtt_ms, 22);
        assert_eq!(mapped.upstreams_omitted, 25);
        assert_eq!(mapped.cache_hits, 1);
        assert_eq!(mapped.coalesce_abandoned, 8);
    }

    #[test]
    fn status_reports_process_and_protocol_values() {
        let service = service(pipeline(), None, CancellationToken::new());
        let status = service.status();
        assert_eq!(status.version, VERSION);
        assert_eq!(status.pid, std::process::id());
        assert_eq!(status.protocol, dns_control::PROTOCOL_VERSION);
        assert!(status.uptime_secs >= 3);
    }

    #[tokio::test]
    async fn stats_and_prometheus_reflect_a_query() {
        let pipeline = pipeline();
        let service = service(pipeline.clone(), None, CancellationToken::new());
        pipeline
            .handle_with_cancel(
                &query_bytes("control.test.", RecordType::A),
                client(),
                Transport::Https,
                CancellationToken::new(),
            )
            .await
            .expect("response");

        let stats = service.stats();
        assert_eq!(stats.queries_total, 1);
        assert_eq!(stats.queries_by_transport.https, 1);
        assert_eq!(stats.responses_total, 1);
        assert_eq!(
            stats.responses_by_rcode[usize::from(ResponseCode::NoError.low())],
            1
        );
        let text = service.prometheus();
        assert!(text.contains("dns_rs_queries_total 1"), "{text}");
        assert!(
            text.contains("dns_rs_queries_by_transport_total{transport=\"https\"} 1"),
            "{text}"
        );
    }

    #[tokio::test]
    async fn reload_without_a_reloader_is_disabled() {
        let service = service(pipeline(), None, CancellationToken::new());
        let error = service.reload().await.expect_err("reload disabled");
        assert!(error.contains("reload is disabled"), "{error}");
    }

    #[tokio::test]
    async fn reload_with_a_reloader_installs_the_new_configuration() {
        let directory = secure_tempdir();
        let path = directory.path().join("dns-rs.toml");
        fs::write(&path, config_text("192.0.2.1")).expect("write config");
        let loaded = dns_config::load(&path).expect("load config");
        let pipeline = PipelineHandle::new(Arc::new(loaded.config));
        let reloader = Reloader::new(path.clone(), pipeline.clone(), None);
        let service = service(pipeline.clone(), Some(reloader), CancellationToken::new());

        fs::write(&path, config_text("192.0.2.2")).expect("rewrite config");
        service.reload().await.expect("reload");

        assert_eq!(answer(&pipeline).await, Ipv4Addr::new(192, 0, 2, 2));
    }

    #[tokio::test]
    async fn reload_reports_a_config_error_and_keeps_the_pipeline() {
        let directory = secure_tempdir();
        let path = directory.path().join("dns-rs.toml");
        fs::write(&path, config_text("192.0.2.1")).expect("write config");
        let loaded = dns_config::load(&path).expect("load config");
        let pipeline = PipelineHandle::new(Arc::new(loaded.config));
        let reloader = Reloader::new(path.clone(), pipeline.clone(), None);
        let service = service(pipeline.clone(), Some(reloader), CancellationToken::new());

        fs::write(&path, "[server\n").expect("write broken config");
        let error = service.reload().await.expect_err("invalid config");
        assert!(error.contains("failed to parse"), "{error}");
        assert_eq!(answer(&pipeline).await, Ipv4Addr::new(192, 0, 2, 1));
    }

    #[test]
    fn stop_cancels_the_shutdown_token() {
        let shutdown = CancellationToken::new();
        let service = service(pipeline(), None, shutdown.clone());
        service.stop();
        assert!(shutdown.is_cancelled());
    }

    #[tokio::test]
    async fn start_binds_configured_paths_and_removes_them_on_shutdown() {
        let directory = secure_tempdir();
        let first = directory.path().join("first.sock");
        let second = directory.path().join("second.sock");
        let config = RemoteControlConfig {
            enabled: true,
            interfaces: vec![first.clone(), second.clone()],
            ..RemoteControlConfig::default()
        };
        let shutdown = CancellationToken::new();

        let paths = start(&config, pipeline(), None, &shutdown, None).expect("start");

        assert_eq!(paths, config.interfaces);
        assert!(first.exists() && second.exists());
        let status = exchange(&first, "{\"command\":\"status\"}\n").await;
        assert!(status.contains("\"result\":\"status\""), "{status}");
        assert!(
            status.contains(&format!("\"version\":\"{VERSION}\"")),
            "{status}"
        );
        assert!(
            status.contains(&format!("\"pid\":{}", std::process::id())),
            "{status}"
        );
        let stats = exchange(&second, "{\"command\":\"stats\"}\n").await;
        assert!(stats.contains("\"queries_total\":0"), "{stats}");

        shutdown.cancel();
        wait_for_removal(&[first, second]).await;
    }

    #[tokio::test]
    async fn start_rejects_a_bad_path_without_binding_earlier_paths() {
        let directory = secure_tempdir();
        let good = directory.path().join("good.sock");
        let config = RemoteControlConfig {
            enabled: true,
            interfaces: vec![good.clone(), PathBuf::from("relative.sock")],
            ..RemoteControlConfig::default()
        };

        let error = start(&config, pipeline(), None, &CancellationToken::new(), None)
            .expect_err("relative path");

        assert!(matches!(error, ControlError::RelativePath(_)), "{error:?}");
        assert!(
            !good.exists(),
            "a failed start must not leave a socket behind"
        );

        let parent_file = directory.path().join("not-a-directory");
        fs::write(&parent_file, b"file").expect("write file");
        let config = RemoteControlConfig {
            enabled: true,
            interfaces: vec![parent_file.join("dns-rs.sock")],
            ..RemoteControlConfig::default()
        };
        let error = start(&config, pipeline(), None, &CancellationToken::new(), None)
            .expect_err("bad parent");
        assert!(matches!(error, ControlError::NotDirectory(_)), "{error:?}");
    }
}
