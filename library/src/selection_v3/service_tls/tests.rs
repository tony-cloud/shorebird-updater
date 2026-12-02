use super::*;
use crate::network::{self, V3Control};
use anyhow::{ensure, Context, Result};
use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName, UnixTime},
    time_provider::TimeProvider,
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use serde_json::json;
use serial_test::serial;
use std::{
    fs,
    io::{Cursor, Read, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/first-party-tls")
}

fn fixture(path: &Value) -> Vec<u8> {
    fs::read(root().join(path.as_str().unwrap())).unwrap()
}

fn controls(base: &str, certificate: Option<&[u8]>) -> ServiceTrust {
    let mut policy = format!("base_url: {base}\nsecurity_development_exceptions: false\n");
    if let Some(der) = certificate {
        policy.push_str(&format!("{CA_PREFIX}{}\n", STANDARD.encode(der)));
    }
    ServiceTrust::admitted(&policy, base, false).unwrap()
}

#[derive(Debug)]
struct FrozenClock(u64);

impl TimeProvider for FrozenClock {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_secs(self.0)))
    }
}

fn test_peer(certificate: &[u8], key: &[u8]) -> Result<ServerConfig> {
    Ok(
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(
                CertificateDer::pem_slice_iter(certificate)
                    .collect::<std::result::Result<Vec<_>, _>>()?,
                PrivateKeyDer::from_pem_slice(key)?,
            )?,
    )
}

fn tls_fixture(input: &Value, now: u64) -> Result<()> {
    let ca = PrivateRoot::from_base64(&STANDARD.encode(fixture(&input["ca_der_file"])))?;
    ensure!(ca.valid_at(now as i64), "Expired private trust");
    let mut roots = RootCertStore::empty();
    let RootCerts::Specific(private) = ca.tls.root_certs() else {
        anyhow::bail!("Private transport did not install its exact CA");
    };
    assert_eq!(private.len(), 1);
    roots.add(CertificateDer::from(private[0].der().to_vec()))?;
    let client = ClientConfig::builder_with_details(
        Arc::new(rustls::crypto::ring::default_provider()),
        Arc::new(FrozenClock(now)),
    )
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let mut client = ClientConnection::new(
        Arc::new(client),
        ServerName::try_from(input["host"].as_str().unwrap().to_owned())?,
    )?;
    let mut server = ServerConnection::new(Arc::new(test_peer(
        &fixture(&input["chain_pem_file"]),
        &fixture(&input["key_pem_file"]),
    )?))?;
    for _ in 0..16 {
        let mut to_server = Vec::new();
        client.write_tls(&mut to_server)?;
        if !to_server.is_empty() {
            server.read_tls(&mut Cursor::new(to_server))?;
            server.process_new_packets()?;
        }
        let mut to_client = Vec::new();
        server.write_tls(&mut to_client)?;
        if !to_client.is_empty() {
            client.read_tls(&mut Cursor::new(to_client))?;
            client.process_new_packets()?;
        }
        if !(server.is_handshaking() || client.is_handshaking()) {
            return Ok(());
        }
    }
    anyhow::bail!("TLS handshake did not finish")
}

fn yaml_fixture(input: &Value) -> Result<()> {
    let body = String::from_utf8(fixture(&input["yaml_file"]))?;
    let text = format!("app_id: 11111111-1111-4111-8111-111111111111\n{body}");
    let yaml = crate::yaml::YamlConfig::from_yaml(&text).map_err(anyhow::Error::msg)?;
    if yaml.selection_protocol != Some(3)
        || yaml
            .security_profile
            .is_none_or(|profile| profile.as_str() == "legacy")
    {
        return Ok(reject_other_protocol_ca(&text)?);
    }
    ServiceTrust::admitted(
        &text,
        yaml.base_url
            .as_deref()
            .context("Missing explicit base URL")?,
        yaml.security_development_exceptions.unwrap_or(false),
    )?;
    Ok(())
}

#[test]
fn frozen_first_party_tls_vectors_match_installed_policy_and_rustls() {
    let corpus: Value = serde_json::from_slice(&fixture(&json!("manifest.json"))).unwrap();
    assert_eq!(corpus["version"], 1);
    for (path, expected) in corpus["files_sha256"].as_object().unwrap() {
        assert_eq!(
            super::super::digest(&fixture(&json!(path))),
            *expected,
            "{path}"
        );
    }
    let mut failures = Vec::new();
    for case in corpus["cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let input = &case["inputs"];
        let at = input["now"]
            .as_str()
            .unwrap_or(corpus["validation_time"].as_str().unwrap());
        let time = super::super::timestamp(at).unwrap() as u64;
        let accepted = match case["operation"].as_str().unwrap() {
            "ca" => {
                let coded = String::from_utf8(fixture(&input["value_file"])).unwrap();
                PrivateRoot::from_base64(&coded).is_ok_and(|ca| ca.valid_at(time as i64))
            }
            "yaml" => yaml_fixture(input).is_ok(),
            "origin" => parse_base(input["base_url"].as_str().unwrap(), true).is_ok_and(|url| {
                url.origin().ascii_serialization() == input["origin"].as_str().unwrap()
                    && url.path().trim_end_matches('/') == input["prefix"].as_str().unwrap()
            }),
            "delivery" => {
                let service = controls(
                    input["base_url"].as_str().unwrap(),
                    Some(&fixture(&json!("certificates/update-ca.der"))),
                );
                let native = input["kind"] == "deliveries";
                let digest = input["wire_sha256"].as_str().unwrap();
                let hops = input["hops"].as_array().unwrap();
                let first = hops[0].as_str().unwrap();
                let mut private = service.authorizes_private_delivery(first, native, digest);
                for current in &hops[1..] {
                    let location = current.as_str().unwrap();
                    let target = Url::parse(location).unwrap();
                    private = private
                        && service.continues_private_delivery(location, &target, native, digest);
                }
                private
            }
            "tls" => tls_fixture(input, time).is_ok(),
            other => panic!("Unknown first-party TLS case operation {other}"),
        };
        let expected = case["expected"].as_str().unwrap();
        let observed = if accepted { "accept" } else { "reject" };
        if observed != expected {
            failures.push(format!("{id}: expected {expected}, observed {observed}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn receive_request(
    listener: TcpListener,
    server: Arc<ServerConfig>,
    response: Vec<u8>,
) -> Result<Option<String>> {
    listener.set_nonblocking(true)?;
    let deadline = Instant::now() + Duration::from_secs(4);
    let socket = loop {
        match listener.accept() {
            Ok((socket, _)) => break socket,
            Err(err)
                if err.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(err) => return Err(err.into()),
        }
    };
    socket.set_nonblocking(false)?;
    socket.set_read_timeout(Some(Duration::from_secs(4)))?;
    socket.set_write_timeout(Some(Duration::from_secs(4)))?;
    let mut peer = StreamOwned::new(ServerConnection::new(server)?, socket);
    let mut input = Vec::new();
    let header_end;
    loop {
        let mut byte = [0; 1];
        if peer.read_exact(&mut byte).is_err() {
            return Ok(None);
        }
        input.push(byte[0]);
        ensure!(input.len() <= 8192, "Unexpected test HTTP request");
        if input.ends_with(b"\r\n\r\n") {
            header_end = input.len();
            break;
        }
    }
    let header = String::from_utf8(input)?;
    let length = header
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<usize>().ok())?
        })
        .unwrap_or(0);
    ensure!(length <= 8192, "Oversized test POST");
    let mut body = vec![0; length];
    peer.read_exact(&mut body)?;
    peer.write_all(&response)?;
    peer.flush()?;
    assert!(header_end <= header.len());
    Ok(Some(header))
}

#[test]
#[serial]
fn installed_control_uses_only_the_admitted_ca_and_refuses_redirects() -> Result<()> {
    crate::testing_reset_config();
    let previous = crate::time::unix_timestamp();
    mock_instant::global::MockClock::set_system_time(Duration::from_secs(1893456000));
    let ca = fixture(&json!("certificates/update-ca.der"));
    let server = Arc::new(test_peer(
        &fixture(&json!("certificates/ip-leaf.pem")),
        &fixture(&json!("certificates/ip-leaf-key.pem")),
    )?);
    let request = json!({
        "version": 3,
        "app_id": "11111111-1111-4111-8111-111111111111",
        "release_version": "test",
    });
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/selection-v3");
    let trust: Value = serde_json::from_slice(&fs::read(
        directory.join("trust/current-generation-1.json"),
    )?)?;
    let delegation: Value =
        serde_json::from_slice(&fs::read(directory.join("certificates/generation-1.json"))?)?;
    let successful_body =
        serde_json::to_string(&json!({"trust": trust, "delegation": delegation}))?;
    // A legacy process CA variable is intentionally ignored, even when it
    // names the same CA as the server's actual certificate chain.
    const OLD_ENV: &str = "SHOREBIRD_PUBLICATION_CA_FILE";
    let old_ca = std::env::var_os(OLD_ENV);
    std::env::set_var(OLD_ENV, root().join("certificates/update-ca.pem"));
    let mut outcomes = Vec::new();
    for (attached_ca, redirect) in [
        (Some(ca.as_slice()), false),
        (None, false),
        (Some(ca.as_slice()), true),
    ] {
        let listener = TcpListener::bind(("127.0.0.1", 0))?;
        let base = format!("https://{}/team", listener.local_addr()?);
        let service = controls(&base, attached_ca);
        let response = if redirect {
            format!("HTTP/1.1 302 Found\r\nLocation: {base}/private\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
        } else {
            format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{successful_body}", successful_body.len())
        };
        let peer = server.clone();
        let thread =
            std::thread::spawn(move || receive_request(listener, peer, response.into_bytes()));
        let result = network::v3_control(&service, V3Control::Authority, &request);
        let request = thread.join().unwrap()?;
        outcomes.push((result.is_ok(), request));
    }
    if let Some(old_ca) = old_ca {
        std::env::set_var(OLD_ENV, old_ca);
    } else {
        std::env::remove_var(OLD_ENV);
    }
    mock_instant::global::MockClock::set_system_time(Duration::from_secs(previous));
    assert!(outcomes[0].0);
    assert_eq!(outcomes[1], (false, None));
    assert!(!outcomes[2].0);
    for (_, captured) in [&outcomes[0], &outcomes[2]] {
        let captured = captured.as_ref().unwrap();
        assert!(captured.starts_with("POST /team/api/v1/patches/update-authority HTTP/"));
        assert!(!captured.to_ascii_lowercase().contains("authorization:"));
    }
    Ok(())
}
