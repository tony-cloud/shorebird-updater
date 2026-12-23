// This file's job is to deal with the update_server and network side
// of the updater library.

use anyhow::{bail, ensure};
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::string::ToString;
use std::sync::Arc;
use std::time::{Duration, Instant};
use ureq::http::{header, HeaderMap, StatusCode};
use ureq::unversioned::resolver::DefaultResolver;
use ureq::unversioned::transport::{
    Buffers, ConnectionDetails, Connector, Either, LazyBuffers, NextTimeout, TcpConnector,
    Transport, TransportAdapter,
};

use crate::config::{current_arch, current_platform, UpdateConfig};
use crate::events::PatchEvent;
use crate::file_errors::{FileOperation, IoResultExt};
use crate::security::TransportRule;
use crate::updater::UpdateError;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const METADATA_TIMEOUT: Duration = Duration::from_secs(30);
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const MAX_ARTIFACT_REDIRECTS: usize = 5;
pub(crate) const MAX_DIFF_DOWNLOAD_BYTES: u64 = 128 * 1024 * 1024;

pub fn patches_check_url(base_url: &str) -> String {
    format!("{base_url}/api/v1/patches/check")
}

fn patches_events_url(base_url: &str) -> String {
    format!("{base_url}/api/v1/patches/events")
}

pub type PatchCheckRequestFn = fn(&str, PatchCheckRequest) -> anyhow::Result<PatchCheckResponse>;
pub type DownloadToPathFn =
    fn(url: &str, dest: &Path, resume_from: u64) -> anyhow::Result<DownloadResult>;
pub type ReportEventFn = fn(&str, CreatePatchEventRequest) -> anyhow::Result<()>;

/// Result of a download operation.
#[derive(Debug, Clone)]
pub struct DownloadResult {
    /// Total bytes written to the file (including any previously downloaded bytes on resume).
    pub total_bytes: u64,
    /// Full artifact length declared by the server, if present.
    pub content_length: Option<u64>,
}

/// A container for network callbacks which can be mocked out for testing.
#[derive(Clone)]
pub struct NetworkHooks {
    /// The function to call to send a patch check request.
    pub patch_check_request_fn: PatchCheckRequestFn,
    /// Optional download override for tests.
    pub download_to_path_fn: Option<DownloadToPathFn>,
    /// The function to call to report patch install success.
    pub report_event_fn: ReportEventFn,
}

// We have to implement Debug by hand since fn types don't implement it.
impl core::fmt::Debug for NetworkHooks {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetworkHooks")
            .field("patch_check_request_fn", &"<fn>")
            .field("download_to_path_fn", &"<fn>")
            .field("report_event_fn", &"<fn>")
            .finish()
    }
}

impl Default for NetworkHooks {
    fn default() -> Self {
        Self {
            patch_check_request_fn: patch_check_request_default,
            download_to_path_fn: None,
            report_event_fn: report_event_default,
        }
    }
}

#[derive(Debug)]
struct PinnedRustlsConnector {
    config: Arc<rustls::ClientConfig>,
}

struct PinnedRustlsTransport {
    buffers: LazyBuffers,
    stream: rustls::StreamOwned<rustls::ClientConnection, TransportAdapter>,
}

impl std::fmt::Debug for PinnedRustlsTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PinnedRustlsTransport").finish_non_exhaustive()
    }
}

impl Transport for PinnedRustlsTransport {
    fn buffers(&mut self) -> &mut dyn Buffers {
        &mut self.buffers
    }

    fn transmit_output(&mut self, amount: usize, timeout: NextTimeout) -> Result<(), ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        let output = &self.buffers.output()[..amount];
        self.stream.write_all(output)?;
        Ok(())
    }

    fn await_input(&mut self, timeout: NextTimeout) -> Result<bool, ureq::Error> {
        self.stream.get_mut().set_timeout(timeout);
        let input = self.buffers.input_append_buf();
        let amount = self.stream.read(input)?;
        self.buffers.input_appended(amount);
        Ok(amount > 0)
    }

    fn is_open(&mut self) -> bool {
        self.stream.get_mut().get_mut().is_open()
    }

    fn is_tls(&self) -> bool {
        true
    }
}

impl<In: Transport> Connector<In> for PinnedRustlsConnector {
    type Out = Either<In, PinnedRustlsTransport>;

    fn connect(
        &self,
        details: &ConnectionDetails,
        chained: Option<In>,
    ) -> Result<Option<Self::Out>, ureq::Error> {
        let Some(transport) = chained else {
            return Err(ureq::Error::Tls("PinnedRustlsConnector missing TCP transport"));
        };
        if !details.needs_tls() || transport.is_tls() {
            return Ok(Some(Either::A(transport)));
        }
        let host = details
            .uri
            .authority()
            .ok_or(ureq::Error::Tls("Missing TLS authority"))?
            .host();
        let name: rustls_pki_types::ServerName<'_> = host
            .try_into()
            .map_err(|_| ureq::Error::Tls("Invalid TLS server name"))?;
        let conn = rustls::ClientConnection::new(self.config.clone(), name.to_owned())
            .map_err(|_| ureq::Error::Tls("Failed to initialize pinned Rustls connection"))?;
        let stream = rustls::StreamOwned {
            conn,
            sock: TransportAdapter::new(transport.boxed()),
        };
        let buffers = LazyBuffers::new(
            details.config.input_buffer_size(),
            details.config.output_buffer_size(),
        );
        Ok(Some(Either::B(PinnedRustlsTransport { buffers, stream })))
    }
}

fn bounded_agent(rule: TransportRule, deadline: Duration) -> ureq::Agent {
    bounded_agent_with_service_tls(rule, deadline, None, None)
}

pub(crate) fn bounded_agent_with_service_tls(
    rule: TransportRule,
    deadline: Duration,
    tls: Option<ureq::tls::TlsConfig>,
    pinned_client_config: Option<Arc<rustls::ClientConfig>>,
) -> ureq::Agent {
    let config = ureq::Agent::config_builder()
        .https_only(rule == TransportRule::HttpsOnly)
        .max_redirects(0)
        .timeout_resolve(Some(CONNECT_TIMEOUT))
        .timeout_connect(Some(CONNECT_TIMEOUT))
        .timeout_global(Some(deadline));
    let config = if rule == TransportRule::Unrestricted {
        config
    } else {
        config.proxy(None)
    };
    if let Some(client_config) = pinned_client_config {
        let connector = TcpConnector::default().chain(PinnedRustlsConnector {
            config: client_config,
        });
        return ureq::Agent::with_parts(config.build(), connector, DefaultResolver::default());
    }
    let config = if let Some(tls) = tls {
        config.tls_config(tls)
    } else {
        config
    };
    config.build().into()
}

fn send_control_request(
    url: &str,
    request: &impl Serialize,
) -> anyhow::Result<ureq::http::Response<ureq::Body>> {
    let policy = crate::security::compiled();
    crate::security::check_origin(&policy, url)?;
    crate::admission::grant()?;
    let result = bounded_agent(policy.transport_rule(), METADATA_TIMEOUT)
        .post(url)
        .send_json(request);
    let response = handle_network_result(result)?;
    if !response.status().is_success() {
        return Err(NetworkError::Server {
            status: response.status().as_u16(),
        }
        .into());
    }
    Ok(response)
}

pub fn patch_check_request_default(
    url: &str,
    request: PatchCheckRequest,
) -> anyhow::Result<PatchCheckResponse> {
    shorebird_info!("Sending patch check request: {}", request.log_line());
    let response = send_control_request(url, &request)?;
    let parsed = response.into_body().read_json()?;
    shorebird_debug!("Patch check response: {:?}", parsed);
    Ok(parsed)
}

/// V2 has its own strict decoder and bounded response. It cannot pass through
/// the legacy optional-signature/no-update response shape.
pub(crate) fn patch_check_v2(
    url: &str,
    context: &crate::selection_v2::RequestContext,
    client_id: &str,
    current_patch: Option<usize>,
    accept_encrypted_patch: bool,
) -> anyhow::Result<Vec<u8>> {
    let mut request = serde_json::to_value(context)?;
    let fields = request.as_object_mut().expect("Request context object");
    fields.remove("client_id_hash"); // The server hashes the exact raw ID.
    fields.insert("client_id".into(), serde_json::json!(client_id));
    fields.insert("selection_protocol".into(), serde_json::json!(2));
    // This transport capability is not part of the server's signed request
    // context. Keep that schema unchanged for response and journal validation.
    if accept_encrypted_patch {
        fields.insert("accept_encrypted_patch".into(), serde_json::json!(true));
    }
    if let Some(number) = current_patch {
        fields.insert("current_patch_number".into(), serde_json::json!(number));
    }
    let response = send_control_request(url, &request)?;
    let mut bytes = Vec::new();
    response
        .into_body()
        .as_reader()
        .take(65537)
        .read_to_end(&mut bytes)?;
    anyhow::ensure!(bytes.len() <= 65536, "V2 response exceeds 64 KiB");
    Ok(bytes)
}

fn invalid_download(message: &'static str) -> anyhow::Error {
    anyhow::Error::new(UpdateError::BadServerResponse).context(message)
}

#[derive(Clone, Copy)]
struct V3Artifact<'a> {
    service: &'a crate::selection_v3::service_tls::ServiceTrust,
    native: bool,
    wire_sha256: &'a str,
}

fn bounded_artifact_response(
    url: &str,
    resume_from: u64,
    timeout: Duration,
    v3_artifact: Option<V3Artifact<'_>>,
) -> anyhow::Result<ureq::http::Response<ureq::Body>> {
    let policy = crate::security::compiled();
    let rule = policy.transport_rule();
    let started = Instant::now();
    let mut target = url::Url::parse(url).map_err(|_| invalid_download("Invalid artifact URL"))?;
    let mut require_https = target.scheme() == "https" || v3_artifact.is_some();
    let mut private = v3_artifact.is_some_and(|artifact| {
        artifact
            .service
            .authorizes_private_delivery(url, artifact.native, artifact.wire_sha256)
    });
    for hop in 0..=MAX_ARTIFACT_REDIRECTS {
        validate_artifact_target(&target, &policy)?;
        if require_https {
            ensure!(
                target.scheme() == "https",
                invalid_download("Artifact redirect refused HTTPS downgrade")
            );
        }
        if v3_artifact.is_some() {
            ensure!(
                target.scheme() == "https" && target.fragment().is_none(),
                invalid_download("Protocol 3 requires a secure artifact URL")
            );
        }
        target.set_fragment(None);
        let remaining = timeout.saturating_sub(started.elapsed());
        ensure!(!remaining.is_zero(), NetworkError::Transport);
        // Build a fresh GET so the previous request's grant stays with its URL.
        crate::admission::grant()?;
        let agent = match v3_artifact {
            Some(artifact) => {
                let tls = if private {
                    artifact.service.private_tls()?
                } else {
                    None
                };
                let pinned = if artifact.service.applies_spki_pins(target.as_str()) {
                    artifact.service.spki_pinned_client_config(private)?
                } else {
                    None
                };
                bounded_agent_with_service_tls(TransportRule::HttpsOnly, remaining, tls, pinned)
            }
            None => bounded_agent(rule, remaining),
        };
        let mut request = agent
            .get(target.as_str())
            .header(header::ACCEPT_ENCODING, "identity");
        if resume_from > 0 {
            request = request.header(header::RANGE, format!("bytes={resume_from}-"));
        }
        crate::admission::grant()?;
        if let Some(artifact) = v3_artifact.filter(|_| private) {
            artifact.service.check_private_time()?;
        }
        let response = match request.call() {
            Err(ureq::Error::StatusCode(416)) if resume_from > 0 => {
                return Err(invalid_download(
                    "Artifact server refused the requested range",
                ));
            }
            result @ (Ok(_)
            | Err(
                ureq::Error::StatusCode(_)
                | ureq::Error::HostNotFound
                | ureq::Error::ConnectionFailed
                | ureq::Error::Timeout(_)
                | ureq::Error::Io(_),
            )) => handle_network_result(result)?,
            // Other ureq errors can include the request URI, which may carry
            // a signed download grant.
            Err(_) => return Err(invalid_download("Invalid artifact HTTP response")),
        };
        let status = response.status();
        if !status.is_redirection() {
            return Ok(response);
        }
        ensure!(
            rule != TransportRule::LoopbackDevelopment
                && hop < MAX_ARTIFACT_REDIRECTS
                && matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308),
            invalid_download("Artifact redirect refused")
        );
        let location = single_header(response.headers(), header::LOCATION)?
            .filter(|value| {
                !value.is_empty()
                    && !value.starts_with('#')
                    && !value.contains('\\')
                    && !value.chars().any(|c| c.is_whitespace() || c.is_control())
            })
            .ok_or_else(|| invalid_download("Missing artifact redirect destination"))?;
        target = target
            .join(location)
            .map_err(|_| invalid_download("Invalid artifact redirect destination"))?;
        if require_https {
            ensure!(
                target.scheme() == "https",
                invalid_download("Artifact redirect refused HTTPS downgrade")
            );
        }
        require_https |= target.scheme() == "https";
        private = private
            && v3_artifact.is_some_and(|artifact| {
                artifact.service.continues_private_delivery(
                    location,
                    &target,
                    artifact.native,
                    artifact.wire_sha256,
                )
            });
    }
    Err(invalid_download("Too many artifact redirects"))
}

fn validate_artifact_target(
    target: &url::Url,
    policy: &crate::security::CompiledPolicy,
) -> anyhow::Result<()> {
    ensure!(
        matches!(target.scheme(), "http" | "https")
            && target.host().is_some()
            && target.port() != Some(0)
            && target.username().is_empty()
            && target.password().is_none(),
        invalid_download("Invalid artifact URL origin")
    );
    crate::security::check_origin(policy, target.as_str())
        .map_err(|_| invalid_download("Artifact URL origin refused"))
}

pub(crate) fn discard_download_file(dest: &Path) -> anyhow::Result<()> {
    match std::fs::remove_file(dest) {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        result => result.with_file_context(FileOperation::DeleteFile, dest),
    }
}

fn check_prefix(dest: &Path, offset: u64, limit: u64) -> anyhow::Result<()> {
    ensure!(
        offset < limit
            && std::fs::symlink_metadata(dest)
                .is_ok_and(|meta| meta.is_file() && meta.len() == offset),
        invalid_download("Local artifact prefix does not match the requested range")
    );
    Ok(())
}

/// Stream an artifact, validating the range before opening a file for append.
fn download_to_path_default(
    url: &str,
    dest: &Path,
    resume_from: u64,
    limit: u64,
    timeout: Duration,
) -> anyhow::Result<DownloadResult> {
    download_bounded(url, dest, resume_from, limit, timeout, None)
}

fn download_bounded(
    url: &str,
    dest: &Path,
    resume_from: u64,
    limit: u64,
    timeout: Duration,
    v3_artifact: Option<V3Artifact<'_>>,
) -> anyhow::Result<DownloadResult> {
    let result = (|| {
        if resume_from > 0 {
            check_prefix(dest, resume_from, limit)?;
        } else {
            discard_download_file(dest)?;
        }
        let response = bounded_artifact_response(url, resume_from, timeout, v3_artifact)?;
        let (offset, content_length) = artifact_length(&response, resume_from, limit)?;
        let mut file = if offset > 0 {
            check_prefix(dest, offset, limit)?;
            let mut options = OpenOptions::new();
            options.write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
            }
            let mut file = options
                .open(dest)
                .with_file_context(FileOperation::WriteFile, dest)?;
            let metadata = file.metadata()?;
            ensure!(
                metadata.is_file() && metadata.len() == offset,
                invalid_download("Local artifact prefix changed before append")
            );
            file.seek(SeekFrom::Start(offset))
                .with_file_context(FileOperation::WriteFile, dest)?;
            file
        } else {
            // A 200 ignores any requested range. Discard the old prefix.
            discard_download_file(dest)?;
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(libc::O_NOFOLLOW);
            }
            options
                .open(dest)
                .with_file_context(FileOperation::CreateFile, dest)?
        };
        let copy_limit = content_length
            .unwrap_or(limit)
            .checked_sub(offset)
            .ok_or_else(|| invalid_download("Artifact offset exceeds declared size"))?;
        let written = copy_body_to_file(
            &mut response.into_body().as_reader(),
            &mut file,
            dest,
            copy_limit,
        )?;
        let total_bytes = offset
            .checked_add(written)
            .filter(|&total| total <= limit)
            .ok_or_else(|| invalid_download("Artifact size exceeds its limit"))?;
        ensure!(
            content_length.is_none_or(|expected| total_bytes == expected),
            invalid_download("Artifact body is shorter than its declared size")
        );
        Ok(DownloadResult {
            total_bytes,
            content_length,
        })
    })();
    if result.as_ref().is_err_and(|error: &anyhow::Error| {
        error.downcast_ref::<UpdateError>() == Some(&UpdateError::BadServerResponse)
    }) {
        discard_download_file(dest)?;
    }
    result
}

fn artifact_length(
    response: &ureq::http::Response<ureq::Body>,
    resume_from: u64,
    limit: u64,
) -> anyhow::Result<(u64, Option<u64>)> {
    let headers = response.headers();
    ensure!(
        single_header(headers, header::CONTENT_ENCODING)?
            .is_none_or(|value| value.eq_ignore_ascii_case("identity")),
        invalid_download("Unexpected artifact content encoding")
    );
    let response_length = single_header(headers, header::CONTENT_LENGTH)?
        .map(|value| {
            decimal(value).ok_or_else(|| invalid_download("Invalid artifact Content-Length"))
        })
        .transpose()?;
    if let Some(transfer) = single_header(headers, header::TRANSFER_ENCODING)? {
        ensure!(
            transfer.eq_ignore_ascii_case("chunked")
                && response.version() == ureq::http::Version::HTTP_11
                && response_length.is_none(),
            invalid_download("Invalid artifact Transfer-Encoding or conflicting length")
        );
    }
    let range = single_header(headers, header::CONTENT_RANGE)?;
    match response.status() {
        StatusCode::OK => {
            ensure!(
                range.is_none() && response_length.is_none_or(|length| length <= limit),
                invalid_download("Invalid full artifact response size or range")
            );
            Ok((0, response_length))
        }
        StatusCode::PARTIAL_CONTENT => {
            let (start, end, total) = range
                .and_then(parse_content_range)
                .ok_or_else(|| invalid_download("Missing or malformed artifact Content-Range"))?;
            ensure!(
                resume_from > 0
                    && start == resume_from
                    && start <= end
                    && end.checked_add(1) == Some(total)
                    && total <= limit
                    && response_length.is_none_or(|length| length == total - start),
                invalid_download("Artifact Content-Range does not match the requested suffix")
            );
            Ok((start, Some(total)))
        }
        _ => Err(invalid_download("Unsupported artifact response status")),
    }
}

fn single_header(headers: &HeaderMap, name: header::HeaderName) -> anyhow::Result<Option<&str>> {
    let mut values = headers.get_all(name).into_iter();
    let value = values.next();
    ensure!(
        values.next().is_none(),
        invalid_download("Duplicate artifact response header")
    );
    value
        .map(|value| {
            value
                .to_str()
                .map_err(|_| invalid_download("Invalid artifact response header"))
        })
        .transpose()
}

fn decimal(value: &str) -> Option<u64> {
    if !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()) {
        value.parse().ok()
    } else {
        None
    }
}

fn parse_content_range(value: &str) -> Option<(u64, u64, u64)> {
    let (unit, range) = value.split_once(' ')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let (bounds, total) = range.split_once('/')?;
    let (start, end) = bounds.split_once('-')?;
    Some((decimal(start)?, decimal(end)?, decimal(total)?))
}

pub fn report_event_default(url: &str, request: CreatePatchEventRequest) -> anyhow::Result<()> {
    send_control_request(url, &request)?;
    Ok(())
}

/// A typed network-layer failure.
///
/// Preserving the failure as a concrete type (rather than a `bail!`-ed string)
/// lets the failure classifier in `updater.rs` distinguish "the server answered
/// with an error status" from "we never reached the server". This is internal
/// enabling work for the categorized-failure surface planned in the
/// `shorebird_code_push` v3 PRD (Change #7: sealed `Failed{category, code,
/// retryable}`). It is intentionally *not* exposed across the C ABI — the FFI
/// still flattens every failure to `SHOREBIRD_UPDATE_ERROR` today.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NetworkError {
    /// The server was reached but responded with a non-success HTTP status.
    Server { status: u16 },
    /// The request never reached the server (offline, DNS failure, connection
    /// refused), or the connection failed mid-response (the peer disconnected,
    /// a timeout).
    Transport,
}

impl std::fmt::Display for NetworkError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // These messages are not shown to end users — they surface only in logs
        // and the server-bound failure diagnostic event. They must stay generic
        // across all network operations (patch check, download, event report).
        match self {
            NetworkError::Server { status } => write!(f, "Request failed with status: {status}"),
            NetworkError::Transport => {
                write!(
                    f,
                    "Network request failed; the server could not be reached."
                )
            }
        }
    }
}

impl std::error::Error for NetworkError {}

/// Maps a raw `ureq` result into our typed [`NetworkError`] (or preserves the
/// underlying `ureq` error for the uncommon cases), returning the response on
/// success.
fn handle_network_result(
    result: Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> anyhow::Result<ureq::http::Response<ureq::Body>> {
    match result {
        Ok(response) => Ok(response),
        Err(ureq::Error::StatusCode(code)) => Err(NetworkError::Server { status: code }.into()),
        // Keep ureq's error as the cause, so logs and the failure event say
        // why the server couldn't be reached (an untrusted certificate, a DNS
        // failure, a refused connection) instead of only that it couldn't.
        Err(
            e @ (ureq::Error::HostNotFound
            | ureq::Error::ConnectionFailed
            | ureq::Error::Timeout(_)
            | ureq::Error::Io(_)
            | ureq::Error::Tls(_)),
        ) => Err(anyhow::Error::new(e).context(NetworkError::Transport)),
        // Never echo raw URIs (which may include query tokens or credentials).
        Err(ureq::Error::RequireHttpsOnly(_)) => {
            bail!("Network request refused: HTTPS is required")
        }
        Err(ureq::Error::BadUri(_)) => bail!("Network request failed: invalid request URI"),
        Err(e) => bail!(e),
    }
}

/// Streams a response body into `file`, keeping read and write failures
/// apart: a body that stops mid-download (the peer disconnected, the
/// connection timed out) is a network failure, and only a failed write is a
/// file failure. `std::io::copy` returns both as one `io::Error`, which
/// reported every dropped connection as "Failed to write to file".
fn copy_body_to_file(
    body: &mut impl Read,
    file: &mut impl Write,
    dest: &Path,
    limit: u64,
) -> anyhow::Result<u64> {
    let mut buf = vec![0u8; 64 * 1024];
    let mut written: u64 = 0;
    loop {
        let remaining = limit
            .checked_sub(written)
            .ok_or_else(|| invalid_download("Artifact body exceeds its size limit"))?;
        let read_size = remaining.saturating_add(1).min(buf.len() as u64) as usize;
        let n = match body.read(&mut buf[..read_size]) {
            Ok(0) => return Ok(written),
            Ok(n) => n,
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.get_ref()
                        .and_then(|cause| cause.downcast_ref::<ureq::Error>()),
                    Some(ureq::Error::Protocol(_) | ureq::Error::BodyStalled),
                ) =>
            {
                return Err(invalid_download("Invalid artifact body framing"));
            }
            Err(e) => return Err(anyhow::Error::new(e).context(NetworkError::Transport)),
        };
        ensure!(
            n as u64 <= remaining,
            invalid_download("Artifact body exceeds its size limit")
        );
        file.write_all(&buf[..n])
            .with_file_context(FileOperation::WriteFile, dest)?;
        written = written
            .checked_add(n as u64)
            .ok_or_else(|| invalid_download("Artifact body exceeds its size limit"))?;
    }
}

#[cfg(test)]
/// Panicking placeholder for tests that should never reach the download step.
pub const UNEXPECTED_DOWNLOAD: DownloadToPathFn = |_, _, _| panic!("unexpected download call");

#[cfg(test)]
/// Panicking placeholder for tests that should never reach the report step.
#[allow(dead_code)]
pub const UNEXPECTED_REPORT: ReportEventFn = |_, _| panic!("unexpected report event call");

#[cfg(test)]
/// Unit tests can call this to mock out the network calls. Use
/// `UNEXPECTED_DOWNLOAD` or `UNEXPECTED_REPORT` for hooks that should
/// not be called in a given test.
pub fn testing_set_network_hooks(
    patch_check_request_fn: PatchCheckRequestFn,
    download_to_path_fn: DownloadToPathFn,
    report_event_fn: ReportEventFn,
) {
    crate::config::with_config_mut(|maybe_config| match maybe_config {
        Some(config) => {
            config.network_hooks = NetworkHooks {
                patch_check_request_fn,
                download_to_path_fn: Some(download_to_path_fn),
                report_event_fn,
            };
        }
        None => {
            panic!("testing_set_network_hooks called before config was initialized");
        }
    });
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct Patch {
    /// The patch number.  Starts at 1 for each new release and increases
    /// monotonically.
    pub number: usize,
    /// The hex-encoded sha256 hash of the final uncompressed patch file.
    /// Legacy: originally "#" before we implemented hash checks (remove).
    pub hash: String,
    /// The URL to download the patch file from.
    pub download_url: String,
    /// The signature of `hash`, if this patch is signed. None otherwise.
    #[serde(default)]
    pub hash_signature: Option<String>,
    /// Authenticated encrypted transport metadata, when delivery is opted in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<crate::encrypted_patch::EncryptionMetadata>,
}

impl Patch {
    /// Signed grants rotate without changing the ciphertext. Retain both the
    /// stable origin/path and authenticated ciphertext hash as resume identity;
    /// never send this synthetic identity to the HTTP client.
    pub(crate) fn download_identity(&self) -> std::borrow::Cow<'_, str> {
        match &self.encryption {
            Some(encryption) => std::borrow::Cow::Owned(format!(
                "encrypted-sha256:{}:{}",
                encryption.encrypted_hash,
                self.download_url
                    .split(['?', '#'])
                    .next()
                    .unwrap_or(&self.download_url)
            )),
            None => std::borrow::Cow::Borrowed(&self.download_url),
        }
    }
}

impl std::fmt::Debug for Patch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Patch")
            .field("number", &self.number)
            .field("hash", &self.hash)
            .field("download_url", &"<redacted>")
            .field("signed", &self.hash_signature.is_some())
            .field("encryption", &self.encryption)
            .finish()
    }
}

/// Any edits to this struct should be made carefully and in accordance with
/// the configured update server's privacy policy.
/// The request body for the patch check endpoint.
#[derive(Clone, Deserialize, Serialize)]
pub struct PatchCheckRequest {
    /// Fresh challenge bound into authenticated responses to prevent replay.
    pub nonce: String,
    /// Only advertised after an application key provider is configured.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub accept_encrypted_patch: bool,
    /// The Shorebird app_id built into the shorebird.yaml in the app.
    /// app_ids are unique to each app and are used to identify the app
    /// within the update server (similar to a bundle identifier).  They
    /// are not secret and are safe to share publicly.
    pub app_id: String,
    /// The Shorebird channel built into the shorebird.yaml in the app.
    /// This is not currently used, but intended for future use to allow
    /// staged rollouts of patches.
    pub channel: String,
    /// The release version from AndroidManifest.xml, Info.plist in the app.
    /// This is used to identify the version of the app that the client is
    /// running.  Patches are keyed to release versions and will only be
    /// offered to clients running the same release version.
    pub release_version: String,
    /// Platform (e.g. "android", "ios", "windows", "macos", "linux").
    pub platform: String,
    /// Architecture we're running (e.g. "aarch64", "x86", "x86_64").
    pub arch: String,
    /// The anonymous install identifier. A random UUID generated by Shorebird,
    /// per install rather than per device, and _not_ the device's UUID or any
    /// other identifier that has meaning outside of Shorebird.
    pub client_id: String,
    /// The number of the patch currently running on the device, if any.
    ///
    /// Supersedes the legacy `patch_number` field. `patch_number` is
    /// retained server-side for compatibility with older clients that still
    /// rely on its short-circuit response path; newer updaters populate
    /// this field instead.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_patch_number: Option<usize>,
}

/// Hand-written so `client_id` cannot reach a log through a `{:?}` render of
/// this struct. The field still serializes, since it is part of the patch
/// check payload the server counts installs from.
impl std::fmt::Debug for PatchCheckRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Destructured without `..` so a field added to this struct fails to
        // compile here rather than silently vanishing from the render.
        let Self {
            app_id,
            channel,
            release_version,
            platform,
            arch,
            client_id: _,
            nonce: _,
            accept_encrypted_patch,
            current_patch_number,
        } = self;
        f.debug_struct("PatchCheckRequest")
            .field("app_id", app_id)
            .field("channel", channel)
            .field("release_version", release_version)
            .field("platform", platform)
            .field("arch", arch)
            .field("client_id", &"<redacted>")
            .field("current_patch_number", current_patch_number)
            .field("accept_encrypted_patch", accept_encrypted_patch)
            .finish()
    }
}

impl PatchCheckRequest {
    pub fn new(
        config: &UpdateConfig,
        client_id: &str,
        current_patch_number: Option<usize>,
    ) -> PatchCheckRequest {
        PatchCheckRequest {
            nonce: uuid::Uuid::new_v4().to_string(),
            accept_encrypted_patch: config.patch_decryption_key_provider.is_some(),
            app_id: config.app_id.clone(),
            channel: config.channel.clone(),
            release_version: config.release_version.clone(),
            platform: current_platform().to_string(),
            arch: current_arch().to_string(),
            client_id: client_id.to_string(),
            current_patch_number,
        }
    }

    /// The fields of this request that are safe to log, in the order
    /// troubleshooting asks users to read them off the line.
    ///
    /// Split out from the log call because `shorebird_info!` expands to
    /// `println!` under `cfg(test)`, so a test cannot assert what the macro
    /// emitted. Returning the line lets a test check that `client_id` is
    /// absent from it.
    fn log_line(&self) -> String {
        // Destructured without `..` so a field added to this struct fails to
        // compile here rather than silently vanishing from the line.
        let Self {
            app_id,
            channel,
            release_version,
            platform,
            arch,
            client_id: _,
            nonce: _,
            accept_encrypted_patch,
            current_patch_number,
        } = self;
        format!(
            "app_id: {app_id}, channel: {channel}, release_version: {release_version}, platform: {platform}, arch: {arch}, current_patch_number: {current_patch_number:?}, accept_encrypted_patch: {accept_encrypted_patch}"
        )
    }
}

/// The request body for the create patch install event endpoint.
///
/// We may want to consider making this more generic if/when we add more events
/// using something like <https://github.com/dtolnay/typetag>.
#[derive(Debug, Serialize)]
pub struct CreatePatchEventRequest {
    pub(crate) event: PatchEvent,
}

/// A response from the server telling us the latest state of patches for this release.
#[derive(Debug, Deserialize, Serialize)]
pub struct PatchCheckResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authentication: Option<crate::response_auth::ResponseAuthentication>,
    pub patch_available: bool,
    #[serde(default)]
    pub patch: Option<Patch>,

    /// A list of patch numbers that have been rolled back by app developers. These should be
    /// uninstalled from the device and not booted from.
    #[serde(default)]
    pub rolled_back_patch_numbers: Option<Vec<usize>>,
}

/// Reports a patch event (e.g., install success/failure) to the server.
pub fn send_patch_event(event: PatchEvent, config: &UpdateConfig) -> anyhow::Result<()> {
    let request = CreatePatchEventRequest { event };

    let report_event_fn = config.network_hooks.report_event_fn;
    let url = &patches_events_url(&config.base_url);
    crate::admission::grant()?;
    report_event_fn(url, request)
}

/// Downloads the file at `url` to `path`, optionally resuming from byte offset
/// `resume_from`. Ensures the parent directory exists before downloading.
pub fn download_to_path(
    network_hooks: &NetworkHooks,
    url: &str,
    path: &Path,
    resume_from: u64,
    limit: u64,
) -> anyhow::Result<DownloadResult> {
    crate::admission::grant()?;
    shorebird_info!("Downloading patch artifact");
    // Download URLs come from the server response, not from the admitted
    // base_url, so a hardened release checks each one before any request.
    crate::security::check_origin(&crate::security::compiled(), url)
        .map_err(|error| invalid_download("Artifact URL origin refused").context(error))?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).with_file_context(FileOperation::CreateDir, parent)?;
    }
    crate::admission::grant()?;
    let result = match network_hooks.download_to_path_fn {
        Some(download) => download(url, path, resume_from),
        None => download_to_path_default(url, path, resume_from, limit, TRANSFER_TIMEOUT),
    }?;
    crate::admission::grant()?;
    shorebird_info!(
        "Downloaded patch to: {:?} ({} bytes)",
        path,
        result.total_bytes
    );
    Ok(result)
}

#[cfg(test)]
mod tests {
    use crate::{network::PatchCheckResponse, time};
    use std::path::Path;

    use super::{patches_events_url, PatchEvent};
    use crate::events::EventType;

    #[test]
    fn check_patch_request_response_deserialization() {
        let data = r#"
    {
        "patch_available": true,
        "patch": {
            "number": 1,
            "download_url": "https://storage.googleapis.com/patch_artifacts/17a28ec1-00cf-452d-bdf9-dbb9acb78600/dlc.vmcode",
            "hash": "1234"
        }
    }"#;

        let response: PatchCheckResponse = serde_json::from_str(data).unwrap();

        assert!(response.patch_available);
        assert!(response.patch.is_some());

        let patch = response.patch.unwrap();
        assert_eq!(patch.number, 1);
        assert_eq!(patch.download_url, "https://storage.googleapis.com/patch_artifacts/17a28ec1-00cf-452d-bdf9-dbb9acb78600/dlc.vmcode");
        assert_eq!(patch.hash, "1234");
    }

    #[test]
    fn patch_check_request_debug_masks_client_id() {
        let request = super::PatchCheckRequest {
            nonce: "test-nonce".to_string(),
            accept_encrypted_patch: false,
            app_id: "app_id".to_string(),
            channel: "stable".to_string(),
            release_version: "1.0.0+1".to_string(),
            platform: "android".to_string(),
            arch: "aarch64".to_string(),
            client_id: "11111111-2222-3333-4444-555555555555".to_string(),
            current_patch_number: Some(3),
        };
        let debug = format!("{:?}", request);
        assert!(!debug.contains("11111111-2222-3333-4444-555555555555"));
        assert!(debug.contains("client_id: \"<redacted>\""));
        assert!(debug.contains("channel: \"stable\""));
    }

    #[test]
    fn patch_check_request_log_line_omits_client_id() {
        let request = super::PatchCheckRequest {
            nonce: "test-nonce".to_string(),
            accept_encrypted_patch: false,
            app_id: "app_id".to_string(),
            channel: "stable".to_string(),
            release_version: "1.0.0+1".to_string(),
            platform: "android".to_string(),
            arch: "aarch64".to_string(),
            client_id: "11111111-2222-3333-4444-555555555555".to_string(),
            current_patch_number: Some(3),
        };
        // Pinned whole rather than by substring: the docs examples of this
        // line are matched to it character for character.
        assert_eq!(
            request.log_line(),
            "app_id: app_id, channel: stable, release_version: 1.0.0+1, platform: android, arch: aarch64, current_patch_number: Some(3), accept_encrypted_patch: false"
        );
        assert!(!request.log_line().contains("client_id"));
    }

    #[test]
    fn patch_check_request_serializes_client_id() {
        let request = super::PatchCheckRequest {
            nonce: "test-nonce".to_string(),
            accept_encrypted_patch: false,
            app_id: "app_id".to_string(),
            channel: "stable".to_string(),
            release_version: "1.0.0+1".to_string(),
            platform: "android".to_string(),
            arch: "aarch64".to_string(),
            client_id: "11111111-2222-3333-4444-555555555555".to_string(),
            current_patch_number: Some(3),
        };
        let json_string = serde_json::to_string(&request).unwrap();
        assert_eq!(
            json_string,
            r#"{"nonce":"test-nonce","app_id":"app_id","channel":"stable","release_version":"1.0.0+1","platform":"android","arch":"aarch64","client_id":"11111111-2222-3333-4444-555555555555","current_patch_number":3}"#
        );
    }

    #[test]
    fn create_patch_install_event_request_serializes() {
        let event = PatchEvent {
            app_id: "app_id".to_string(),
            client_id: "client_id".to_string(),
            arch: "arch".to_string(),
            patch_number: 1,
            platform: "platform".to_string(),
            release_version: "release_version".to_string(),
            identifier: EventType::PatchInstallSuccess,
            timestamp: 1234,
            message: None,
            failure_category: None,
            event_id: None,
        };
        let request = super::CreatePatchEventRequest { event };
        let json_string = serde_json::to_string(&request).unwrap();
        assert_eq!(
            json_string,
            r#"{"event":{"app_id":"app_id","arch":"arch","client_id":"client_id","type":"__patch_install__","patch_number":1,"platform":"platform","release_version":"release_version","timestamp":1234,"message":null}}"#
        )
    }

    #[test]
    fn create_patch_event_request_serializes_with_failure_category() {
        // Locks the wire key (`failure_category`) the server reads. When None,
        // the field is omitted entirely (see the other serialization tests).
        let event = PatchEvent {
            app_id: "app_id".to_string(),
            client_id: "client_id".to_string(),
            arch: "arch".to_string(),
            patch_number: 1,
            platform: "platform".to_string(),
            release_version: "release_version".to_string(),
            identifier: EventType::PatchUpdateFailure,
            timestamp: 1234,
            message: Some("update_failure: patch 1 failed (...)".to_string()),
            failure_category: Some("network".to_string()),
            event_id: None,
        };
        let json_string = serde_json::to_string(&event).unwrap();
        assert!(
            json_string.contains(r#""failure_category":"network""#),
            "expected failure_category in: {json_string}"
        );
    }

    #[test]
    fn create_patch_install_event_request_serializes_with_message() {
        let event = PatchEvent {
            app_id: "app_id".to_string(),
            client_id: "client_id".to_string(),
            arch: "arch".to_string(),
            patch_number: 1,
            platform: "platform".to_string(),
            release_version: "release_version".to_string(),
            identifier: EventType::PatchInstallSuccess,
            timestamp: 1234,
            message: Some("hello".to_string()),
            failure_category: None,
            event_id: None,
        };
        let request = super::CreatePatchEventRequest { event };
        let json_string = serde_json::to_string(&request).unwrap();
        assert_eq!(
            json_string,
            r#"{"event":{"app_id":"app_id","arch":"arch","client_id":"client_id","type":"__patch_install__","patch_number":1,"platform":"platform","release_version":"release_version","timestamp":1234,"message":"hello"}}"#
        )
    }

    // This confirms that the default network hooks throw an error in cfg(test).
    // In cfg(not(test)) they should be set to the default implementation
    // which makes real network calls.
    #[test]
    fn default_network_hooks_throws() {
        let network_hooks = super::NetworkHooks::default();
        let result = (network_hooks.patch_check_request_fn)(
            "",
            super::PatchCheckRequest {
                nonce: "test-nonce".to_string(),
                accept_encrypted_patch: false,
                app_id: "".to_string(),
                channel: "".to_string(),
                release_version: "".to_string(),
                platform: "".to_string(),
                arch: "".to_string(),
                client_id: "".to_string(),
                current_patch_number: None,
            },
        );
        assert!(result.is_err());
        assert!(network_hooks.download_to_path_fn.is_none());
    }

    #[test]
    fn network_hooks_debug() {
        let network_hooks = super::NetworkHooks::default();
        let debug = format!("{:?}", network_hooks);
        assert!(debug.contains("patch_check_request_fn"));
        assert!(debug.contains("download_to_path_fn"));
        assert!(debug.contains("report_event_fn"));
    }

    #[test]
    #[serial_test::serial]
    fn download_to_path_no_internet() {
        crate::testing_reset_config();
        let dir = tempfile::tempdir().unwrap();
        let result = super::download_to_path_default(
            "http://asdfasdfasdfasdfasdf.asdfasdf/patch/1",
            &dir.path().join("artifact"),
            0,
            super::MAX_DIFF_DOWNLOAD_BYTES,
            super::TRANSFER_TIMEOUT,
        );
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().to_string(),
            "Network request failed; the server could not be reached."
        );
    }

    #[test]
    fn handle_network_result_ok() {
        let body = ureq::Body::builder().mime_type("text/plain").data("");
        let response = ureq::http::Response::builder()
            .status(200)
            .body(body)
            .unwrap();

        let result = super::handle_network_result(Ok(response));

        assert!(result.is_ok());
    }

    #[test]
    fn handle_network_result_http_status_not_ok() {
        let result = super::handle_network_result(Err(ureq::Error::StatusCode(500)));

        assert!(result.is_err());
        let err = result.err().unwrap();
        assert_eq!(err.to_string(), "Request failed with status: 500");
    }

    #[test]
    fn handle_network_result_keeps_transport_cause() {
        // What ureq reports when a TLS-inspecting proxy presents a root that
        // isn't in the updater's trust store.
        let io = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid peer certificate: UnknownIssuer",
        );
        let err = super::handle_network_result(Err(ureq::Error::Io(io))).unwrap_err();

        assert_eq!(
            err.downcast_ref::<super::NetworkError>(),
            Some(&super::NetworkError::Transport)
        );
        assert_eq!(
            format!("{err:#}"),
            "Network request failed; the server could not be reached.: \
             io: invalid peer certificate: UnknownIssuer"
        );
    }

    /// A body that yields `data`, then fails the way ureq does when the
    /// server drops the connection mid-download.
    struct DroppedBody<'a> {
        data: &'a [u8],
    }

    impl std::io::Read for DroppedBody<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.data.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "Peer disconnected",
                ));
            }
            let n = self.data.len().min(buf.len());
            buf[..n].copy_from_slice(&self.data[..n]);
            self.data = &self.data[n..];
            Ok(n)
        }
    }

    /// A file whose writes fail because the disk is full.
    struct FullDisk;

    impl std::io::Write for FullDisk {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::StorageFull))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn copy_body_to_file_copies_whole_body() {
        let mut out = Vec::new();
        super::copy_body_to_file(&mut &b"patch bytes"[..], &mut out, Path::new("dest"), 11)
            .unwrap();
        assert_eq!(out, b"patch bytes");
    }

    #[test]
    fn copy_body_to_file_dropped_connection_is_network() {
        let mut out = Vec::new();
        let err = super::copy_body_to_file(
            &mut DroppedBody { data: b"partial" },
            &mut out,
            Path::new("dest"),
            10,
        )
        .unwrap_err();

        // The bytes before the drop are kept, so the next attempt resumes.
        assert_eq!(out, b"partial");
        assert_eq!(
            crate::updater::classify_failure(&err),
            crate::updater::FailureCategory::Network
        );
        assert_eq!(
            format!("{err:#}"),
            "Network request failed; the server could not be reached.: Peer disconnected"
        );
    }

    #[test]
    fn copy_body_to_file_write_failure_is_file_error() {
        let err = super::copy_body_to_file(
            &mut &b"patch bytes"[..],
            &mut FullDisk,
            Path::new("dest"),
            11,
        )
        .unwrap_err();

        assert_eq!(
            crate::updater::classify_failure(&err),
            crate::updater::FailureCategory::OutOfSpace
        );
        assert!(err
            .to_string()
            .starts_with("Failed to write to file 'dest'"));
    }

    fn raw_artifact_server(
        response: &'static [u8],
        pause: std::time::Duration,
    ) -> (String, std::thread::JoinHandle<String>) {
        use std::io::{BufRead, BufReader, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/artifact", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(super::CONNECT_TIMEOUT))
                .unwrap();
            let mut reader = BufReader::new(&mut socket);
            let mut request = String::new();
            loop {
                let mut line = String::new();
                assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                request.push_str(&line);
            }
            socket.write_all(response).unwrap();
            std::thread::sleep(pause);
            request.to_ascii_lowercase()
        });
        (url, handle)
    }

    #[test]
    #[serial_test::serial]
    fn body_limit_applies_to_chunked_and_close_delimited_downloads() {
        crate::testing_reset_config();
        for (response, body) in [
            (
                &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n2\r\ncd\r\n0\r\n\r\n"[..],
                &b"abcd"[..],
            ),
            (
                &b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabcd"[..],
                &b"abcd"[..],
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("patch");
            for limit in [3, 4] {
                let (url, server) = raw_artifact_server(response, std::time::Duration::ZERO);
                let result =
                    super::download_to_path_default(&url, &path, 0, limit, super::TRANSFER_TIMEOUT);
                let request = server.join().unwrap();
                assert!(request.contains("accept-encoding: identity\r\n"));
                if limit == 3 {
                    assert!(result.unwrap_err().to_string().contains("size limit"));
                    assert!(!path.exists());
                } else {
                    let download = result.unwrap();
                    assert_eq!(download.total_bytes, 4);
                    assert_eq!(download.content_length, None);
                    assert_eq!(std::fs::read(&path).unwrap(), body);
                }
            }
        }
    }

    #[test]
    #[serial_test::serial]
    fn invalid_artifact_lengths_and_framing_are_discarded() {
        crate::testing_reset_config();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("patch");
        for response in [
            &b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabcde"[..],
            &b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Encoding: gzip\r\n\r\nabcd"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n4\r\nabcd\r\n0\r\n\r\n"[..],
            &b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\nx\r\n"[..],
        ] {
            let (url, server) = raw_artifact_server(response, std::time::Duration::ZERO);
            let error = super::download_to_path_default(&url, &path, 0, 4, super::TRANSFER_TIMEOUT)
                .unwrap_err();
            assert_eq!(
                error.downcast_ref::<crate::UpdateError>(),
                Some(&crate::UpdateError::BadServerResponse),
                "{error:#}"
            );
            assert!(!path.exists());
            server.join().unwrap();
        }
    }

    #[test]
    #[serial_test::serial]
    fn rejects_invalid_partial_responses_and_discards_the_prefix() {
        crate::testing_reset_config();
        let mut server = mockito::Server::new();
        let url = format!("{}/artifact", server.url());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("patch");
        for (range, body) in [
            (None, "cd"),
            (Some("bytes 1-3/4"), "bcd"),
            (Some("bytes 2-4/4"), "cde"),
            (Some("bytes 2-3/5"), "cd"),
            (Some("bytes 2-4/5"), "cde"),
            (Some("bytes 2-3/*"), "cd"),
            (Some("bytes 2-3/4"), "c"),
            (Some("bytes 2-3/4"), "cde"),
        ] {
            std::fs::write(&path, b"ab").unwrap();
            let mut fixture = server
                .mock("GET", "/artifact")
                .match_header("range", "bytes=2-")
                .with_status(206)
                .with_body(body);
            if let Some(range) = range {
                fixture = fixture.with_header("content-range", range);
            }
            let fixture = fixture.create();
            let error = super::download_to_path_default(&url, &path, 2, 4, super::TRANSFER_TIMEOUT)
                .unwrap_err();
            assert_eq!(
                error.downcast_ref::<crate::UpdateError>(),
                Some(&crate::UpdateError::BadServerResponse),
                "{range:?}: {error:#}"
            );
            assert!(!path.exists(), "{range:?}");
            fixture.assert();
            fixture.remove();
        }
    }

    #[test]
    #[serial_test::serial]
    fn unsolicited_range_and_incompatible_local_prefix_fail() {
        crate::testing_reset_config();
        let mut server = mockito::Server::new();
        let url = format!("{}/artifact", server.url());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("patch");
        let fixture = server
            .mock("GET", "/artifact")
            .match_header("range", mockito::Matcher::Missing)
            .with_status(206)
            .with_header("content-range", "bytes 0-3/4")
            .with_body("abcd")
            .expect(1)
            .create();
        std::fs::write(&path, b"abc").unwrap();
        assert!(
            super::download_to_path_default(&url, &path, 2, 4, super::TRANSFER_TIMEOUT).is_err()
        );
        assert!(!path.exists());
        assert!(
            super::download_to_path_default(&url, &path, 0, 4, super::TRANSFER_TIMEOUT).is_err()
        );
        assert!(!path.exists());
        fixture.assert();
    }

    #[test]
    #[serial_test::serial]
    fn ignored_range_restarts_from_zero() {
        crate::testing_reset_config();
        let mut server = mockito::Server::new();
        let url = format!("{}/artifact", server.url());
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("patch");
        std::fs::write(&path, b"bad").unwrap();
        let fixture = server
            .mock("GET", "/artifact")
            .match_header("range", "bytes=3-")
            .with_status(200)
            .with_body("abcd")
            .create();
        let result =
            super::download_to_path_default(&url, &path, 3, 4, super::TRANSFER_TIMEOUT).unwrap();
        assert_eq!(result.total_bytes, 4);
        assert_eq!(result.content_length, Some(4));
        assert_eq!(std::fs::read(path).unwrap(), b"abcd");
        fixture.assert();
    }

    #[test]
    #[serial_test::serial]
    fn transfer_deadline_covers_the_body_and_retains_the_prefix() {
        crate::testing_reset_config();
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("patch");
        let (url, server) = raw_artifact_server(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nab",
            Duration::from_secs(1),
        );
        let error = super::download_to_path_default(&url, &path, 0, 4, Duration::from_millis(500))
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<super::NetworkError>(),
            Some(&super::NetworkError::Transport)
        );
        assert!(format!("{error:#}").contains("timeout"));
        assert_eq!(std::fs::read(path).unwrap(), b"ab");
        server.join().unwrap();
    }

    #[test]
    fn handle_network_result_no_internet() {
        let event = PatchEvent {
            app_id: "app_id".to_string(),
            client_id: "client_id".to_string(),
            arch: "arch".to_string(),
            patch_number: 2,
            platform: "platform".to_string(),
            release_version: "release_version".to_string(),
            identifier: EventType::PatchInstallSuccess,
            timestamp: time::unix_timestamp(),
            message: None,
            failure_category: None,
            event_id: None,
        };
        let result = super::report_event_default(
            // Make the request to a non-existent URL, which will trigger the
            // same error as a lack of internet connection.
            &patches_events_url("http://asdfasdfasdfasdfasdf.asdfasdf"),
            super::CreatePatchEventRequest { event },
        );

        assert!(result.is_err());
        let error = result.err().unwrap();
        assert_eq!(
            error.to_string(),
            "Network request failed; the server could not be reached."
        )
    }

    #[test]
    fn handle_network_result_unknown_error() {
        let result = super::report_event_default(
            // Make the request to an incorrectly formatted URL, which will
            // trigger an error.
            &patches_events_url("does_not_exist"),
            super::CreatePatchEventRequest {
                event: PatchEvent {
                    app_id: "app_id".to_string(),
                    client_id: "client_id".to_string(),
                    arch: "arch".to_string(),
                    patch_number: 2,
                    platform: "platform".to_string(),
                    release_version: "release_version".to_string(),
                    identifier: EventType::PatchInstallSuccess,
                    timestamp: time::unix_timestamp(),
                    message: None,
                    failure_category: None,
                    event_id: None,
                },
            },
        );

        assert!(result.is_err());
    }

    mod hardened_transport {
        use crate::network::{
            bounded_agent, download_to_path, send_control_request, validate_artifact_target,
            NetworkError, NetworkHooks, MAX_DIFF_DOWNLOAD_BYTES, METADATA_TIMEOUT,
        };
        use crate::security::{testing_set_compiled_policy, TransportRule};

        fn refusing_hook(
            _url: &str,
            _dest: &std::path::Path,
            _resume_from: u64,
        ) -> anyhow::Result<crate::network::DownloadResult> {
            panic!("a refused origin must not reach the network");
        }

        fn accepting_hook(
            _url: &str,
            _dest: &std::path::Path,
            _resume_from: u64,
        ) -> anyhow::Result<crate::network::DownloadResult> {
            Ok(crate::network::DownloadResult {
                total_bytes: 0,
                content_length: None,
            })
        }

        #[test]
        #[serial_test::serial]
        fn hardened_download_refuses_http_before_any_request() {
            crate::testing_reset_config();
            for policy in [
                crate::security::tests::hardened(),
                // P5: hardened-diversified is hardened for every transport rule.
                crate::security::tests::diversified(),
            ] {
                hardened_download_refuses_http_under(policy);
            }
        }

        fn hardened_download_refuses_http_under(policy: crate::security::CompiledPolicy) {
            let tmp = tempfile::tempdir().unwrap();
            let refusing = NetworkHooks {
                download_to_path_fn: Some(refusing_hook),
                ..NetworkHooks::default()
            };
            testing_set_compiled_policy(Some(policy));
            let http = download_to_path(
                &refusing,
                "http://cdn.example.com/p",
                &tmp.path().join("p"),
                0,
                MAX_DIFF_DOWNLOAD_BYTES,
            );
            let creds = download_to_path(
                &refusing,
                "https://u:p@cdn.example.com/p",
                &tmp.path().join("p"),
                0,
                MAX_DIFF_DOWNLOAD_BYTES,
            );
            let https = download_to_path(
                &NetworkHooks {
                    download_to_path_fn: Some(accepting_hook),
                    ..NetworkHooks::default()
                },
                "https://cdn.example.com/p",
                &tmp.path().join("p"),
                0,
                MAX_DIFF_DOWNLOAD_BYTES,
            );
            testing_set_compiled_policy(None);
            assert!(http.unwrap_err().to_string().contains("https origin"));
            assert!(creds.is_err());
            assert!(https.is_ok());
        }

        #[test]
        #[serial_test::serial]
        fn legacy_download_still_accepts_http() {
            crate::testing_reset_config();
            let tmp = tempfile::tempdir().unwrap();
            let hooks = NetworkHooks {
                download_to_path_fn: Some(accepting_hook),
                ..NetworkHooks::default()
            };
            assert!(download_to_path(
                &hooks,
                "http://cdn.example.com/p",
                &tmp.path().join("p"),
                0,
                MAX_DIFF_DOWNLOAD_BYTES,
            )
            .is_ok());
        }

        #[test]
        fn https_only_rule_refuses_plain_http_requests() {
            let mut server = mockito::Server::new();
            let mock = server.mock("GET", "/p").with_status(200).expect(0).create();
            let result = bounded_agent(TransportRule::HttpsOnly, METADATA_TIMEOUT)
                .get(format!("{}/p", server.url()))
                .call();
            assert!(matches!(result, Err(ureq::Error::RequireHttpsOnly(_))));
            mock.assert();
        }

        #[test]
        fn hardened_transport_ignores_environment_proxy() {
            // Isolate environment changes from other tests in the harness.
            const CHILD: &str = "SHOREBIRD_PROXY_TEST_CHILD";
            if std::env::var_os(CHILD).is_some() {
                for rule in [TransportRule::HttpsOnly, TransportRule::LoopbackDevelopment] {
                    assert!(bounded_agent(rule, METADATA_TIMEOUT)
                        .config()
                        .proxy()
                        .is_none());
                }
                assert!(bounded_agent(TransportRule::Unrestricted, METADATA_TIMEOUT)
                    .config()
                    .proxy()
                    .is_some());
                return;
            }
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "network::tests::hardened_transport::hardened_transport_ignores_environment_proxy",
                ])
                .env(CHILD, "1")
                .env("ALL_PROXY", "http://127.0.0.1:1")
                .output()
                .unwrap();
            assert!(
                child.status.success(),
                "{}",
                String::from_utf8_lossy(&child.stdout)
            );
            assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
        }

        #[test]
        #[serial_test::serial]
        fn control_request_rejects_redirect_without_forwarding_post() {
            crate::testing_reset_config();
            let mut origin = mockito::Server::new();
            let mut destination = mockito::Server::new();
            let landed = destination.mock("POST", "/end").expect(0).create();
            let redirect = origin
                .mock("POST", "/start")
                .with_status(307)
                .with_header("location", &format!("{}/end", destination.url()))
                .create();
            let result = send_control_request(
                &format!("{}/start", origin.url()),
                &serde_json::json!({"client_id": "private-id"}),
            );
            assert_eq!(
                result.unwrap_err().downcast_ref::<NetworkError>(),
                Some(&NetworkError::Server { status: 307 })
            );
            redirect.assert();
            landed.assert();
        }

        #[test]
        fn redirect_targets_validate_https_and_redact_grants() {
            let policy = crate::security::tests::hardened();
            let base =
                url::Url::parse("https://origin.example/a/start?grant=initial-secret").unwrap();
            for location in [
                "http://destination.example/final?grant=redirect-secret",
                "https://user:password@destination.example/final?grant=redirect-secret",
            ] {
                let error =
                    validate_artifact_target(&base.join(location).unwrap(), &policy).unwrap_err();
                let message = format!("{error:#}");
                assert!(!message.contains("initial-secret"));
                assert!(!message.contains("redirect-secret"));
                assert!(!message.contains("password"));
            }
            let relative = base.join("../final").unwrap();
            validate_artifact_target(&relative, &policy).unwrap();
            assert_eq!(relative.as_str(), "https://origin.example/final");
        }

        #[test]
        #[serial_test::serial]
        fn development_refuses_artifact_redirect_and_legacy_sends_only_the_new_url() {
            crate::testing_reset_config();
            let mut server = mockito::Server::new();
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("patch");
            let redirect = server
                .mock("GET", "/a/start?grant=origin-secret")
                .with_status(302)
                .with_header("location", "../final")
                .with_header("set-cookie", "origin_secret=secret; Path=/")
                .expect(2)
                .create();
            let landed = server
                .mock("GET", "/final")
                .match_header("authorization", mockito::Matcher::Missing)
                .match_header("cookie", mockito::Matcher::Missing)
                .match_header("referer", mockito::Matcher::Missing)
                .with_body("patch")
                .expect(1)
                .create();
            let start = format!("{}/a/start?grant=origin-secret", server.url());
            let mut development = crate::security::tests::hardened();
            development.development_exceptions = true;
            testing_set_compiled_policy(Some(development));
            let result = download_to_path(&NetworkHooks::default(), &start, &path, 0, 5);
            testing_set_compiled_policy(None);
            assert!(result.unwrap_err().to_string().contains("redirect refused"));
            assert!(!path.exists());
            download_to_path(&NetworkHooks::default(), &start, &path, 0, 5).unwrap();
            assert_eq!(std::fs::read(path).unwrap(), b"patch");
            redirect.assert();
            landed.assert();
        }

        #[test]
        #[serial_test::serial]
        fn range_resume_rejects_u64_max_overflow_duplicate_headers_and_bad_chunked_suffix() {
            crate::testing_reset_config();
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("patch");

            // Overflowing end == u64::MAX, start > end, and duplicate Content-Range/Content-Length.
            for response in [
                &b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 2-18446744073709551615/18446744073709551615\r\nContent-Length: 2\r\n\r\ncd"[..],
                &b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 2-1/4\r\nContent-Length: 2\r\n\r\ncd"[..],
                &b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 2-3/4\r\nContent-Range: bytes 2-3/4\r\nContent-Length: 2\r\n\r\ncd"[..],
                &b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 2-3/4\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\ncd"[..],
                &b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 2-3/4\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nc\r\n0\r\n\r\n"[..],
                &b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 2-3/4\r\nTransfer-Encoding: chunked\r\n\r\n3\r\ncde\r\n0\r\n\r\n"[..],
            ] {
                std::fs::write(&path, b"ab").unwrap();
                let (url, server) = super::raw_artifact_server(response, std::time::Duration::ZERO);
                let err = super::super::download_to_path_default(
                    &url,
                    &path,
                    2,
                    4,
                    super::super::TRANSFER_TIMEOUT,
                )
                .unwrap_err();
                assert_eq!(
                    err.downcast_ref::<crate::UpdateError>(),
                    Some(&crate::UpdateError::BadServerResponse),
                    "{err:#}"
                );
                assert!(!path.exists());
                server.join().unwrap();
            }

            // Valid open-ended 206 chunked resume with exact suffix succeeds.
            std::fs::write(&path, b"ab").unwrap();
            let (url, server) = super::raw_artifact_server(
                b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 2-3/4\r\nTransfer-Encoding: chunked\r\n\r\n2\r\ncd\r\n0\r\n\r\n",
                std::time::Duration::ZERO,
            );
            let res = super::super::download_to_path_default(
                &url,
                &path,
                2,
                4,
                super::super::TRANSFER_TIMEOUT,
            )
            .unwrap();
            assert_eq!(res.total_bytes, 4);
            assert_eq!(res.content_length, Some(4));
            assert_eq!(std::fs::read(&path).unwrap(), b"abcd");
            server.join().unwrap();
        }

        #[test]
        #[serial_test::serial]
        fn artifact_redirect_rejects_bad_location_and_port_zero() {
            crate::testing_reset_config();
            let policy = crate::security::CompiledPolicy::legacy();
            assert!(
                validate_artifact_target(&url::Url::parse("https://example.com:0/p").unwrap(), &policy)
                    .is_err()
            );
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("patch");
            for response in [
                &b"HTTP/1.1 302 Found\r\nLocation: https://evil.example\\@good.example/p\r\nContent-Length: 0\r\n\r\n"[..],
                &b"HTTP/1.1 302 Found\r\nLocation: https://example.com/a b\r\nContent-Length: 0\r\n\r\n"[..],
            ] {
                let (url, server) = super::raw_artifact_server(response, std::time::Duration::ZERO);
                let err = super::super::download_to_path_default(
                    &url,
                    &path,
                    0,
                    16,
                    super::super::TRANSFER_TIMEOUT,
                )
                .unwrap_err();
                assert_eq!(
                    err.downcast_ref::<crate::UpdateError>(),
                    Some(&crate::UpdateError::BadServerResponse)
                );
                assert!(!path.exists());
                server.join().unwrap();
            }
        }

        #[test]
        fn handle_network_result_redacts_uris_and_classifies_tls_as_transport() {
            let https_err = super::super::handle_network_result(Err(
                ureq::Error::RequireHttpsOnly(
                    "http://cdn.example.com/p?grant=top-secret-token".to_string(),
                ),
            ))
            .unwrap_err();
            assert!(!format!("{https_err:#}").contains("top-secret-token"));
            assert!(!format!("{https_err:#}").contains("cdn.example.com"));

            let uri_err = super::super::handle_network_result(Err(ureq::Error::BadUri(
                "https://user:supersecret@cdn.example.com/p?token=secret-grant".to_string(),
            )))
            .unwrap_err();
            assert!(!format!("{uri_err:#}").contains("supersecret"));
            assert!(!format!("{uri_err:#}").contains("secret-grant"));

            let tls_err =
                super::super::handle_network_result(Err(ureq::Error::Tls("pin mismatch")))
                    .unwrap_err();
            assert_eq!(
                tls_err.downcast_ref::<NetworkError>(),
                Some(&NetworkError::Transport)
            );
        }

        #[test]
        #[serial_test::serial]
        fn delivery_redirect_refuses_https_downgrade_and_drops_private_ca_and_pins_on_foreign_origin() {
            use base64::{engine::general_purpose::STANDARD, Engine};
            use rustls::{
                pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
                ServerConfig, ServerConnection,
            };
            use std::{
                io::{Read, Write},
                net::TcpListener,
                path::Path,
                sync::Arc,
                time::Duration,
            };

            crate::testing_reset_config();
            let previous = crate::time::unix_timestamp();
            mock_instant::global::MockClock::set_system_time(Duration::from_secs(1893456000));

            let cert_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("testdata/first-party-tls/certificates");
            let ca_der = std::fs::read(cert_dir.join("update-ca.der")).unwrap();
            let leaf_pem = std::fs::read(cert_dir.join("ip-leaf.pem")).unwrap();
            let key_pem = std::fs::read(cert_dir.join("ip-leaf-key.pem")).unwrap();
            let leaf_der = CertificateDer::from_pem_slice(&leaf_pem).unwrap();
            let pin_ip = crate::selection_v3::spki_pins::format_pin(
                &crate::selection_v3::spki_pins::spki_sha256(leaf_der.as_ref()).unwrap(),
            );
            let pin_backup = crate::selection_v3::spki_pins::format_pin(&[0x55u8; 32]);

            let spawn_tls = |response: Vec<u8>| -> (u16, std::thread::JoinHandle<()>) {
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let port = listener.local_addr().unwrap().port();
                let provider = Arc::new(rustls::crypto::ring::default_provider());
                let server_cfg = Arc::new(
                    ServerConfig::builder_with_provider(provider)
                        .with_safe_default_protocol_versions()
                        .unwrap()
                        .with_no_client_auth()
                        .with_single_cert(
                            CertificateDer::pem_slice_iter(&leaf_pem)
                                .collect::<std::result::Result<Vec<_>, _>>()
                                .unwrap(),
                            PrivateKeyDer::from_pem_slice(&key_pem).unwrap(),
                        )
                        .unwrap(),
                );
                let handle = std::thread::spawn(move || {
                    if let Ok((mut stream, _)) = listener.accept() {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                        let conn = ServerConnection::new(server_cfg).unwrap();
                        let mut tls = rustls::StreamOwned::new(conn, &mut stream);
                        let mut input = Vec::new();
                        let mut byte = [0u8; 1];
                        while tls.read_exact(&mut byte).is_ok() {
                            input.push(byte[0]);
                            if input.len() > 8192 || input.ends_with(b"\r\n\r\n") {
                                break;
                            }
                        }
                        if input.ends_with(b"\r\n\r\n") {
                            let header = String::from_utf8_lossy(&input);
                            let body_len = header
                                .lines()
                                .find_map(|line| {
                                    let (name, value) = line.split_once(':')?;
                                    name.eq_ignore_ascii_case("content-length")
                                        .then(|| value.trim().parse::<usize>().ok())?
                                })
                                .unwrap_or(0);
                            if body_len <= 8192 {
                                let mut body = vec![0u8; body_len];
                                if tls.read_exact(&mut body).is_ok() {
                                    let _ = tls.write_all(&response);
                                    let _ = tls.flush();
                                }
                            }
                        }
                    }
                });
                (port, handle)
            };

            let sha = "a".repeat(64);
            let dir = tempfile::tempdir().unwrap();
            let dest = dir.path().join("artifact");

            // 1. HTTPS -> HTTP downgrade on redirect is refused before touching the HTTP target.
            let mut http_target = mockito::Server::new();
            let http_mock = http_target
                .mock("GET", "/downgraded")
                .with_body("evil")
                .expect(0)
                .create();
            let (port_down, h_down) = spawn_tls(
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: {}/downgraded\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    http_target.url()
                )
                .into_bytes(),
            );
            let base_down = format!("https://127.0.0.1:{port_down}");
            let yaml_down = format!(
                "app_id: app\nbase_url: {base_down}\nselection_protocol: 3\nsecurity_development_exceptions: false\nupdate_service_ca_der: {}\nupdate_service_spki_pins: {pin_ip},{pin_backup}\n",
                STANDARD.encode(&ca_der)
            );
            let service_down =
                crate::selection_v3::service_tls::ServiceTrust::admitted_for_test(&yaml_down, &base_down, false)
                    .unwrap();
            let start_down = format!("{base_down}/storage/dl/releases/immutable-v3/deliveries/{sha}");
            let err = super::super::download_bounded(
                &start_down,
                &dest,
                0,
                16,
                Duration::from_secs(5),
                Some(super::super::V3Artifact {
                    service: &service_down,
                    native: true,
                    wire_sha256: &sha,
                }),
            )
            .unwrap_err();
            assert!(
                err.to_string().contains("HTTPS downgrade"),
                "unexpected error: {err:#}"
            );
            assert!(!dest.exists());
            http_mock.assert();
            h_down.join().unwrap();

            // 2. Redirect from private-CA + SPKI-pinned first-party origin to a foreign HTTPS
            //    origin (different port) drops private CA & SPKI pins: foreign server presenting
            //    the private CA leaf MUST fail WebPKI verification instead of succeeding.
            let (port_foreign, h_foreign) = spawn_tls(
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nevil".to_vec(),
            );
            let (port_origin, h_origin) = spawn_tls(
                format!(
                    "HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1:{port_foreign}/foreign\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
                .into_bytes(),
            );
            let base_origin = format!("https://127.0.0.1:{port_origin}");
            let yaml_origin = format!(
                "app_id: app\nbase_url: {base_origin}\nselection_protocol: 3\nsecurity_development_exceptions: false\nupdate_service_ca_der: {}\nupdate_service_spki_pins: {pin_ip},{pin_backup}\n",
                STANDARD.encode(&ca_der)
            );
            let service_origin = crate::selection_v3::service_tls::ServiceTrust::admitted_for_test(
                &yaml_origin,
                &base_origin,
                false,
            )
            .unwrap();
            let start_origin =
                format!("{base_origin}/storage/dl/releases/immutable-v3/deliveries/{sha}");
            let err = super::super::download_bounded(
                &start_origin,
                &dest,
                0,
                16,
                Duration::from_secs(5),
                Some(super::super::V3Artifact {
                    service: &service_origin,
                    native: true,
                    wire_sha256: &sha,
                }),
            )
            .unwrap_err();
            assert!(!dest.exists(), "foreign private-CA redirect must fail: {err:#}");
            h_origin.join().unwrap();
            h_foreign.join().unwrap();

            // 3. v3_control rejects duplicate or non-decimal Content-Length headers.
            let (port_ctl, h_ctl) = spawn_tls(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_vec(),
            );
            let base_ctl = format!("https://127.0.0.1:{port_ctl}");
            let yaml_ctl = format!(
                "app_id: app\nbase_url: {base_ctl}\nselection_protocol: 3\nsecurity_development_exceptions: false\nupdate_service_ca_der: {}\n",
                STANDARD.encode(&ca_der)
            );
            let service_ctl =
                crate::selection_v3::service_tls::ServiceTrust::admitted_for_test(&yaml_ctl, &base_ctl, false)
                    .unwrap();
            let ctl_err = super::super::v3_control(
                &service_ctl,
                super::super::V3Control::Authority,
                &serde_json::json!({
                    "version": 3,
                    "app_id": "11111111-1111-4111-8111-111111111111",
                    "release_version": "1.0.0",
                }),
            )
            .unwrap_err();
            assert!(
                ctl_err.to_string().contains("Invalid control response length"),
                "{ctl_err:#}"
            );
            h_ctl.join().unwrap();

            mock_instant::global::MockClock::set_system_time(Duration::from_secs(previous));
        }
    }
}

/// A v3 device request can only use the four installed control routes.
/// Successful responses still need the corresponding signed-content or proof checks.
pub(crate) enum V3Control {
    Authority,
    Check,
    Challenge,
    RedeemEnrollment,
    RedeemKey,
}
impl V3Control {
    fn fields(&self) -> (&'static str, &'static str, &'static str, bool) {
        match self {
            Self::Authority => (
                "update-authority",
                "authority-request",
                "authority-response",
                false,
            ),
            Self::Check => ("check", "check-request", "check-response", false),
            Self::Challenge => (
                "key-challenges",
                "challenge-request",
                "challenge-response",
                true,
            ),
            Self::RedeemEnrollment => (
                "key-redemptions",
                "redemption-request",
                "enrollment-response",
                true,
            ),
            Self::RedeemKey => (
                "key-redemptions",
                "redemption-request",
                "key-response",
                true,
            ),
        }
    }
}
pub(crate) fn v3_control(
    service: &crate::selection_v3::service_tls::ServiceTrust,
    operation: V3Control,
    request: &serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    ensure!(
        !matches!(operation, V3Control::Check),
        "Patch checks require separate authority parsing"
    );
    let (_, _, response_type, no_store) = operation.fields();
    let mut body = v3_control_body(service, operation, request)?;
    let result =
        crate::selection_v3::device_body(response_type, &body).map_err(anyhow::Error::from);
    if no_store {
        crate::encrypted_patch::wipe(&mut body);
    }
    result
}

pub(crate) fn v3_check(
    service: &crate::selection_v3::service_tls::ServiceTrust,
    request: &serde_json::Value,
) -> anyhow::Result<Vec<u8>> {
    v3_control_body(service, V3Control::Check, request)
}

#[cfg(test)]
pub(crate) mod v3_testing {
    use super::V3Control;
    use serde_json::Value;
    use std::cell::RefCell;

    type Control = dyn Fn(V3Control, &Value) -> anyhow::Result<Vec<u8>>;
    thread_local! {
        static CONTROL: RefCell<Option<Box<Control>>> = const { RefCell::new(None) };
    }

    pub(crate) fn with_control<T>(
        control: impl Fn(V3Control, &Value) -> anyhow::Result<Vec<u8>> + 'static,
        test: impl FnOnce() -> T,
    ) -> T {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                CONTROL.with_borrow_mut(|handler| *handler = None);
            }
        }
        CONTROL.with_borrow_mut(|handler| {
            assert!(handler.is_none());
            *handler = Some(Box::new(control));
        });
        let _reset = Reset;
        test()
    }

    pub(super) fn call(operation: V3Control, request: &Value) -> Option<anyhow::Result<Vec<u8>>> {
        CONTROL.with_borrow(|handler| handler.as_ref().map(|call| call(operation, request)))
    }
}

fn v3_control_body(
    service: &crate::selection_v3::service_tls::ServiceTrust,
    operation: V3Control,
    request: &serde_json::Value,
) -> anyhow::Result<Vec<u8>> {
    use crate::selection_v3::device_body;
    let (path, request_type, _, no_store) = operation.fields();
    let bytes = serde_json::to_vec(request)?;
    device_body(request_type, &bytes)?;
    crate::admission::grant()?;
    #[cfg(test)]
    if let Some(response) = v3_testing::call(operation, request) {
        return response;
    }
    let uri = service.control_endpoint(path);
    let agent = bounded_agent_with_service_tls(
        TransportRule::HttpsOnly,
        METADATA_TIMEOUT,
        service.private_tls()?,
        service.spki_pinned_client_config(true)?,
    );
    let builder = agent
        .post(uri.as_str())
        .header("Content-Type", "application/json")
        .header("Accept", "application/json");
    let builder = if no_store {
        builder.header("Cache-Control", "no-store")
    } else {
        builder
    };
    crate::admission::grant()?;
    service.check_private_time()?;
    let response = builder.send(bytes.as_slice()).map_err(|e| match e {
        ureq::Error::StatusCode(status) => NetworkError::Server { status },
        _ => NetworkError::Transport,
    })?;
    let status = response.status();
    ensure!(
        status.is_success() && status != StatusCode::NO_CONTENT,
        NetworkError::Server {
            status: status.as_u16()
        }
    );
    if no_store {
        ensure!(
            response
                .headers()
                .get_all(header::CACHE_CONTROL)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .flat_map(|s| s.split(','))
                .any(|v| v.trim().eq_ignore_ascii_case("no-store")),
            "Provisioning response requires no-store"
        );
    }
    let cap = if no_store { 8192 } else { 256 * 1024 };
    ensure!(
        single_header(response.headers(), header::CONTENT_ENCODING)
            .map_err(|_| anyhow::anyhow!("Invalid control response encoding"))?
            .is_none_or(|value| value.eq_ignore_ascii_case("identity")),
        "Unexpected control response content encoding"
    );
    let declared_length = single_header(response.headers(), header::CONTENT_LENGTH)
        .map_err(|_| anyhow::anyhow!("Invalid control response length"))?
        .map(|value| {
            decimal(value).ok_or_else(|| anyhow::anyhow!("Invalid control response length"))
        })
        .transpose()?;
    if let Some(length) = declared_length {
        ensure!(length <= cap as u64, "Invalid control response length");
    }
    if let Some(transfer) = single_header(response.headers(), header::TRANSFER_ENCODING)
        .map_err(|_| anyhow::anyhow!("Invalid control response transfer encoding"))?
    {
        ensure!(
            transfer.eq_ignore_ascii_case("chunked")
                && response.version() == ureq::http::Version::HTTP_11
                && declared_length.is_none(),
            "Invalid control response Transfer-Encoding or conflicting length"
        );
    }
    let mut body = Vec::new();
    let read = response
        .into_body()
        .as_reader()
        .take(cap as u64 + 1)
        .read_to_end(&mut body);
    if read.is_err() || body.len() > cap {
        if no_store {
            crate::encrypted_patch::wipe(&mut body);
        }
        ensure!(read.is_ok(), NetworkError::Transport);
        anyhow::bail!("Control response exceeds its limit");
    }
    Ok(body)
}

pub(crate) fn download_v3(
    config: &UpdateConfig,
    selected: &crate::selection_v3::Selection,
    path: &Path,
    limit: u64,
) -> anyhow::Result<DownloadResult> {
    crate::admission::grant()?;
    let package = config
        .selection_package
        .as_ref()
        .ok_or_else(|| invalid_download("Missing installed update authority"))?;
    let delivery = &selected.online.payload["delivery"];
    let url = delivery["download_url"]
        .as_str()
        .ok_or_else(|| invalid_download("Missing approved delivery URL"))?;
    let wire_sha256 = delivery["wire"]["sha256"]
        .as_str()
        .ok_or_else(|| invalid_download("Missing approved delivery hash"))?;
    let max_limit = if selected.native() {
        crate::encrypted_patch::MAX_CIPHERTEXT_BYTES
    } else {
        MAX_DIFF_DOWNLOAD_BYTES
    };
    ensure!(
        limit <= max_limit,
        invalid_download("Artifact size exceeds supported download limit")
    );
    if let Some(download) = config.network_hooks.download_to_path_fn {
        crate::admission::grant()?;
        return download(url, path, 0);
    }
    let artifact = V3Artifact {
        service: &package.service,
        native: selected.native(),
        wire_sha256,
    };
    download_bounded(url, path, 0, limit, TRANSFER_TIMEOUT, Some(artifact))
}
