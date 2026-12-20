//! Bind a verified authority snapshot to the installed package and measured release scope.
use super::journal::{
    AuthorityRecord, BindingRecord, GrantRecord, Journal, Mode, Observation, State,
};
use super::service_tls::ServiceTrust;
use super::{
    array, digest, ensure, number, profile, same, shape, string, verify_trust, Authority, Error,
    Result, Selection, TARGET,
};
use crate::{
    integrity::{BuildManifest, ManifestSource},
    release_trust::VerifiedTrust,
    security::CompiledPolicy,
    selection_v2::ReleaseScope,
    yaml::YamlConfig,
};
use base64::{engine::general_purpose as b64, Engine};
use serde_json::{json, Value};
use std::path::Path;

#[derive(Debug)]
pub(crate) struct Package {
    pub release: Value,
    pub manifest_sha256: String,
    pub signer_key_id: String,
    pub service: ServiceTrust,
    pin: Vec<u8>,
    minimum: u64,
    development: bool,
    trust: VerifiedTrust,
    // Process-local only. A status read must never call Keychain under a journal lock.
    missing_link_key: std::sync::Mutex<Option<(Value, Value)>>,
}

impl Package {
    pub(crate) fn admitted(
        policy: &CompiledPolicy,
        manifest: &BuildManifest,
        source: &ManifestSource,
        yaml: &YamlConfig,
        build: String,
        authenticated_text: &str,
    ) -> Result<Self> {
        let pin = b64::STANDARD
            .decode(policy.release_root.as_ref().ok_or(Error::Trust)?)
            .map_err(|_| Error::Trust)?;
        let token = source.token.as_deref().ok_or(Error::Trust)?;
        let mut parts = token.split('.');
        let _prefix = parts.next().ok_or(Error::Malformed)?;
        let encoded_manifest = parts.next().ok_or(Error::Malformed)?;
        let encoded_signature = parts.next().ok_or(Error::Malformed)?;
        let encoded_bundle = parts.next().ok_or(Error::Malformed)?;
        ensure(parts.next().is_none(), Error::Malformed)?;
        let decode = |s: &str, cap: usize| {
            ensure(s.len() <= cap.div_ceil(3) * 4, Error::Malformed)?;
            let bytes = b64::URL_SAFE_NO_PAD
                .decode(s)
                .map_err(|_| Error::Malformed)?;
            ensure(
                bytes.len() <= cap && b64::URL_SAFE_NO_PAD.encode(&bytes) == s,
                Error::Malformed,
            )?;
            Ok(bytes)
        };
        let bytes = decode(encoded_manifest, 16 * 1024)?;
        super::wire::parse(&bytes, 16 * 1024, true)?;
        ensure(
            decode(encoded_signature, 64)?.len() == 64
                && digest(&bytes) == hex::encode(manifest.signed_json_sha256),
            Error::Trust,
        )?;
        let bundle = decode(encoded_bundle, 32768)?;
        let bundle = super::wire::parse(&bundle, 32768, false)?;
        let trust = verify_trust(
            &pin,
            policy.min_delegations_version,
            &bundle,
            policy.development_exceptions,
        )?;
        ensure(
            manifest.delegations_sha256 == hex::encode(trust.delegations_sha256),
            Error::Trust,
        )?;
        let release = json!({"app_id":yaml.app_id,"release_version":build,"toolchain_id":manifest.toolchain_id,
            "security_profile":manifest.security_profile,"diversification_profile_id":manifest.diversification_profile_id()});
        shape("release", &release)?;
        profile(&release)?;
        Ok(Self {
            release,
            manifest_sha256: hex::encode(manifest.signed_json_sha256),
            signer_key_id: manifest.signer_key_id.clone(),
            service: ServiceTrust::admitted(
                authenticated_text,
                yaml.base_url.as_deref().ok_or(Error::Scope)?,
                policy.development_exceptions,
            )?,
            pin,
            minimum: policy.min_delegations_version,
            development: policy.development_exceptions,
            trust,
            missing_link_key: std::sync::Mutex::new(None),
        })
    }

    pub(super) fn observe_link_key(&self, selection: &Selection, available: bool) {
        if !selection.linked() {
            return;
        }
        let payload = &selection.online.payload;
        let identity = (
            payload["grant_sha256"].clone(),
            payload["delivery"]["encryption"]["key_id"].clone(),
        );
        let mut missing = self.missing_link_key.lock().expect("Key status poisoned");
        if !available {
            *missing = Some(identity);
        } else if missing.as_ref() == Some(&identity) {
            *missing = None;
        }
    }

    pub(super) fn link_key_missing(&self, selection: &Selection) -> bool {
        let payload = &selection.online.payload;
        self.missing_link_key
            .lock()
            .expect("Key status poisoned")
            .as_ref()
            .is_some_and(|(grant, key)| {
                *grant == payload["grant_sha256"]
                    && *key == payload["delivery"]["encryption"]["key_id"]
            })
    }

    pub(crate) fn check_scope(
        &self,
        scope: &ReleaseScope,
        yaml: &YamlConfig,
        engine_budget: u64,
    ) -> Result<()> {
        ensure(
            self.release["app_id"] == scope.app_id
                && self.release["release_version"] == scope.release_version,
            Error::Scope,
        )?;
        let native = super::uses_native_transport(&scope.runtime_profile);
        scope.validate_for_protocol(3).map_err(|_| Error::Scope)?;
        ensure(
            yaml.runtime_mode.as_deref().unwrap_or("native-aot")
                == if native {
                    scope.runtime_profile.as_str()
                } else {
                    "dart-bytecode-interpreter"
                },
            Error::Scope,
        )?;
        ensure(
            yaml.full_replacement.as_deref().unwrap_or("false")
                == if scope.runtime_profile == "interpreter-full" {
                    "true"
                } else {
                    "false"
                }
                && yaml.structural_updates.as_deref().unwrap_or("false")
                    == if scope.runtime_profile == "interpreter-structural" {
                        "true"
                    } else {
                        "false"
                    },
            Error::Scope,
        )?;
        ensure(
            yaml.host_abi == scope.host_abi_hash
                && yaml.replacement_base_hash.as_deref()
                    == if native {
                        None
                    } else {
                        Some(scope.base_artifact_hash.as_str())
                    },
            Error::Scope,
        )?;
        if native {
            ensure(
                self.release["security_profile"] == "hardened" && engine_budget > 0,
                Error::Scope,
            )?;
            if let Some(limit) = &yaml.native_image_limit {
                let limit = limit.parse::<u64>().map_err(|_| Error::Malformed)?;
                ensure(limit > 0 && engine_budget <= limit, Error::Scope)?;
            }
        }
        Ok(())
    }
    fn journal(&self, storage: &Path) -> anyhow::Result<Journal> {
        Journal::open(
            storage,
            &json!({"app_id":self.release["app_id"],"release_version":self.release["release_version"],"compiled_root_sha256":digest(&self.pin)}),
        )
    }

    #[cfg(test)]
    pub(super) fn lock_journal_for_test(&self, storage: &Path) -> anyhow::Result<std::fs::File> {
        self.journal(storage)?.lock_for_test()
    }
    fn verify(
        &self,
        record: &AuthorityRecord,
        now: u64,
        previous: Option<&Authority>,
    ) -> Result<Authority> {
        let auth = Authority::verify(
            &record.delegation,
            &record.trust,
            &self.pin,
            self.minimum,
            self.development,
            now,
            previous,
            std::slice::from_ref(&self.trust),
            Some(&self.release),
            false,
        )?;
        ensure(
            auth.generation == record.generation && auth.signed.digest == record.delegation_sha256,
            Error::Conflict,
        )?;
        Ok(auth)
    }
    fn target_id(&self, authority: &Authority, scope: &ReleaseScope) -> Result<String> {
        let scope = serde_json::to_value(scope).map_err(|_| Error::Scope)?;
        authority
            .targets
            .iter()
            .find(|(_, target)| {
                same(&scope, target, TARGET) && target["manifest_sha256"] == self.manifest_sha256
            })
            .map(|(id, _)| id.clone())
            .ok_or(Error::Scope)
    }

    /// This transaction runs before parsing a selection or asking for content.
    pub(crate) fn learn(
        &self,
        storage: &Path,
        scope: &ReleaseScope,
        trust: &Value,
        delegation: &Value,
        sample: impl Fn() -> u64,
    ) -> anyhow::Result<()> {
        let journal = self.journal(storage)?;
        journal.transact(Mode::OnlineRecovery, |s| {
            let effective = s.advance_time(sample())?;
            let previous = match s
                .authority
                .as_ref()
                .map(|old| self.verify(old, effective, None))
                .transpose()
            {
                Ok(previous) => previous,
                Err(_) => {
                    // Losing authentication of the stored head requires a new online
                    // snapshot and nonce-bound decision before any protected use.
                    s.forget_unverifiable_head();
                    None
                }
            };
            let auth = Authority::verify(
                delegation,
                trust,
                &self.pin,
                self.minimum,
                self.development,
                effective,
                previous.as_ref(),
                std::slice::from_ref(&self.trust),
                Some(&self.release),
                false,
            )?;
            if let Some(previous) = previous
                .as_ref()
                .filter(|old| old.generation == auth.generation)
            {
                s.retain_verified_grants(|grant| {
                    verified_record(previous, grant, effective, u64::MAX).is_ok()
                });
            }
            self.target_id(&auth, scope)?;
            s.learn_authority(AuthorityRecord {
                generation: auth.generation,
                delegation_sha256: auth.signed.digest,
                trust: trust.clone(),
                delegation: delegation.clone(),
            })
        })
    }
    fn issued(
        &self,
        s: &State,
        scope: &ReleaseScope,
        now: u64,
    ) -> anyhow::Result<(Authority, String)> {
        let record = s.authority.as_ref().ok_or(Error::Trust)?;
        let authority = self.verify(record, now, None)?;
        let target = self.target_id(&authority, scope)?;
        Ok((authority, target))
    }
    fn usable_build(&self, authority: &Authority) -> Result<()> {
        ensure(
            !array(&authority.signed.payload["revoked_key_ids"])?
                .iter()
                .any(|id| id == &self.signer_key_id),
            Error::Revoked,
        )
    }

    pub(crate) fn request(
        &self,
        storage: &Path,
        scope: &ReleaseScope,
        client: &str,
        channel: &str,
        sample: impl Fn() -> u64,
    ) -> anyhow::Result<Value> {
        self.journal(storage)?.inspect_at(sample, |s, effective| {
            let (authority, tid) = self.issued(s, scope, effective)?;
            authority.active_at(effective)?;
            self.usable_build(&authority)?;
            let client = digest(client.as_bytes());
            let prior = prior(&authority, s.grant(&tid, &client));
            let mut q = serde_json::to_value(scope)?;
            for (k, v) in self.release.as_object().ok_or(Error::Scope)? {
                q[k] = v.clone();
            }
            q["manifest_sha256"] = json!(self.manifest_sha256);
            q["client_id_hash"] = json!(client);
            q["channel"] = json!(channel);
            q["nonce"] = json!(uuid::Uuid::new_v4().to_string());
            q["prior"] = prior;
            super::validate_q(&q)?;
            Ok(q)
        })
    }
    pub(crate) fn accept(
        &self,
        storage: &Path,
        scope: &ReleaseScope,
        client: &str,
        request: &Value,
        statement: &Value,
        online: &Value,
        native_limit: u64,
        sample: impl Fn() -> u64,
    ) -> anyhow::Result<String> {
        self.journal(storage)?.inspect_at(sample, |s, effective| {
            let (authority, tid) = self.issued(s, scope, effective)?;
            self.usable_build(&authority)?;
            let client = digest(client.as_bytes());
            ensure(
                request["client_id_hash"] == client
                    && request["prior"] == prior(&authority, s.grant(&tid, &client)),
                Error::Conflict,
            )?;
            let selected = Selection::verify(
                online,
                statement,
                &authority,
                request,
                effective,
                native_limit,
                true,
            )?;
            let g = &selected.online.payload["grant"];
            ensure(g["target_id"] == tid, Error::Scope)?;
            let outcome = selected.status(effective)?.to_owned();
            s.accept_grant(
                authority.generation,
                &authority.signed.digest,
                GrantRecord {
                    target_id: tid,
                    client_id_hash: client,
                    epoch: number(&g["descriptor"]["epoch"])?,
                    grant_sha256: string(&selected.online.payload["grant_sha256"])?.to_owned(),
                    statement: statement.clone(),
                    selection: online.clone(),
                    requires_refresh: false,
                },
            )?;
            Ok(outcome)
        })
    }
    pub(super) fn with_current<T>(
        &self,
        storage: &Path,
        scope: &ReleaseScope,
        client: &str,
        native_limit: u64,
        sample: impl Fn() -> u64,
        f: impl FnOnce(
            Option<Selection>,
            &mut Observation<'_>,
            Option<&BindingRecord>,
            u64,
        ) -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        self.journal(storage)?
            .after_time_commit(sample, |observation| {
                let effective = observation.floor();
                let (authority, tid) = self.issued(observation.state(), scope, effective)?;
                if self.usable_build(&authority).is_err() {
                    return f(None, observation, None, authority.generation);
                }
                let client = digest(client.as_bytes());
                let binding = observation.state().binding(&tid, &client).cloned();
                let Some(g) = observation
                    .state()
                    .grant(&tid, &client)
                    .filter(|g| !g.requires_refresh)
                else {
                    return f(None, observation, binding.as_ref(), authority.generation);
                };
                let selected = verified_record(&authority, g, effective, native_limit)?;
                ensure(
                    selected.online.payload["grant"]["target_id"] == tid
                        && selected.online.payload["request"]["client_id_hash"] == client,
                    Error::Scope,
                )?;
                f(
                    Some(selected),
                    observation,
                    binding.as_ref(),
                    authority.generation,
                )
            })
    }

    #[cfg(test)]
    pub(crate) fn current(
        &self,
        storage: &Path,
        scope: &ReleaseScope,
        client: &str,
        native_limit: u64,
        now: u64,
    ) -> anyhow::Result<(Option<Selection>, u64)> {
        self.with_current(
            storage,
            scope,
            client,
            native_limit,
            || now,
            |grant, time, _, _| Ok((grant, time.fresh()?)),
        )
    }

    pub(super) fn enrollment(
        &self,
        storage: &Path,
        scope: &ReleaseScope,
        client: &str,
        confirmation: Option<(&Value, &Value)>,
    ) -> anyhow::Result<(Value, u64)> {
        self.journal(storage)?
            .inspect_at(crate::time::unix_timestamp, |s, now| {
                let (authority, tid) = self.issued(s, scope, now)?;
                authority.active_at(now)?;
                self.usable_build(&authority)?;
                let context = json!({
                    "app_id": self.release["app_id"],
                    "release_version": self.release["release_version"],
                    "target_id": tid,
                    "client_id_hash": digest(client.as_bytes()),
                    "generation": authority.generation.to_string(),
                    "delegation_sha256": authority.signed.digest,
                });
                if let Some((initial, response)) = confirmation {
                    ensure(initial == &context, Error::Conflict)?;
                    s.confirm_binding(BindingRecord {
                        target_id: tid,
                        client_id_hash: string(&context["client_id_hash"])?.to_owned(),
                        installation_key_id: string(&response["installation_key_id"])?.to_owned(),
                        binding_revision: number(&response["binding_revision"])?,
                    })?;
                }
                Ok((context, now))
            })
    }
}
fn verified_record(
    authority: &Authority,
    g: &GrantRecord,
    now: u64,
    native_limit: u64,
) -> Result<Selection> {
    let payload = super::Signed::open("online-selection", &g.selection)?.payload;
    ensure(
        payload["request"]["client_id_hash"] == g.client_id_hash,
        Error::Scope,
    )?;
    let selected = Selection::verify(
        &g.selection,
        &g.statement,
        authority,
        &payload["request"],
        now,
        native_limit,
        false,
    )?;
    let grant = &selected.online.payload["grant"];
    ensure(
        grant["target_id"] == g.target_id
            && number(&grant["descriptor"]["epoch"])? == g.epoch
            && selected.online.payload["grant_sha256"] == g.grant_sha256,
        Error::Conflict,
    )?;
    Ok(selected)
}
fn prior(authority: &Authority, record: Option<&GrantRecord>) -> Value {
    json!({"generation":authority.generation.to_string(),"delegation_sha256":authority.signed.digest,"epoch":record.map_or(0,|r|r.epoch).to_string(),"grant_sha256":record.map(|r|&r.grant_sha256)})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integrity;
    const NOW: u64 = 1893456000;
    const CLIENT: &str = "fixture installation A";
    fn input(name: &str) -> Vec<u8> {
        std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("testdata/selection-v3")
                .join(name),
        )
        .unwrap()
    }
    fn doc(name: &str) -> Value {
        super::super::wire::parse(&input(name), 256 * 1024, false).unwrap()
    }
    fn package() -> (Package, ReleaseScope) {
        let yaml = String::from_utf8(input("package/linux/shorebird.yaml")).unwrap();
        let source = integrity::split_source(&yaml);
        let root = String::from_utf8(input("trust/pin.json")).unwrap();
        let mut policy = integrity::tests::policy_with_root(&root, 1);
        // The frozen interoperability corpus uses publicly documented signing keys.
        policy.development_exceptions = true;
        let manifest = integrity::verify_token(&policy, source.token.as_ref().unwrap()).unwrap();
        let parsed = YamlConfig::from_yaml(&yaml).unwrap();
        let build = super::super::verify_installed_policy(&parsed, &yaml).unwrap();
        let package =
            Package::admitted(&policy, &manifest, &source, &parsed, build, &yaml).unwrap();
        let target = doc("package/target-native.json");
        let scope = ReleaseScope {
            release_version: package.release["release_version"]
                .as_str()
                .unwrap()
                .to_owned(),
            app_id: parsed.app_id.clone(),
            platform: "linux".into(),
            arch: "x86_64".into(),
            runtime_profile: "native-aot".into(),
            base_artifact_hash: target["base_artifact_hash"].as_str().unwrap().into(),
            host_abi_hash: None,
        };
        package.check_scope(&scope, &parsed, 4096).unwrap();
        (package, scope)
    }
    #[test]
    fn authentic_head_commits_before_selection_and_survives_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path();
        let (pkg, scope) = package();
        let (trust, authority) = (
            doc("trust/current-generation-1.json"),
            doc("certificates/generation-1.json"),
        );
        pkg.learn(path, &scope, &trust, &authority, || NOW).unwrap();
        let request = doc("requests/approved-native-delivery.json")["request"].clone();
        let mut q = pkg
            .request(
                path,
                &scope,
                CLIENT,
                request["channel"].as_str().unwrap(),
                || NOW,
            )
            .unwrap();
        assert_ne!(q["nonce"], request["nonce"]);
        q["nonce"] = request["nonce"].clone();
        assert_eq!(q, request);
        let selection = doc("certificates/selection-native.json");
        let statement = doc("certificates/artifact-native.json");
        assert_eq!(
            pkg.accept(
                path,
                &scope,
                CLIENT,
                &request,
                &statement,
                &selection,
                4096,
                || NOW
            )
            .unwrap(),
            "patch"
        );
        let (pkg, scope) = package();
        let (restored, floor) = pkg.current(path, &scope, CLIENT, 4096, NOW - 3600).unwrap();
        assert_eq!(floor, NOW);
        assert_eq!(restored.unwrap().status(floor).unwrap(), "patch");
        assert!(pkg
            .current(path, &scope, "other client", 4096, NOW)
            .unwrap()
            .0
            .is_none());
        let new_trust = doc("trust/current-generation-3.json");
        let new_authority = doc("certificates/generation-3.json");
        pkg.learn(path, &scope, &new_trust, &new_authority, || NOW)
            .unwrap();
        assert!(pkg
            .accept(
                path,
                &scope,
                CLIENT,
                &request,
                &statement,
                &selection,
                4096,
                || NOW
            )
            .is_err());
        assert!(pkg.learn(path, &scope, &trust, &authority, || NOW).is_err());
        let (pkg, scope) = package();
        assert!(pkg
            .current(path, &scope, CLIENT, 4096, NOW)
            .unwrap()
            .0
            .is_none());
    }
}

impl Package {
    /// Fetch and persist certificates independently of the selection signer.
    pub(crate) fn refresh_authority(
        &self,
        storage: &Path,
        scope: &ReleaseScope,
    ) -> anyhow::Result<()> {
        let body = json!({"version":3,"app_id":self.release["app_id"],"release_version":self.release["release_version"]});
        let response =
            crate::network::v3_control(&self.service, crate::network::V3Control::Authority, &body)?;
        self.learn(
            storage,
            scope,
            &response["trust"],
            &response["delegation"],
            crate::time::unix_timestamp,
        )
    }
    pub(crate) fn check(
        &self,
        storage: &Path,
        scope: &ReleaseScope,
        client: &str,
        channel: &str,
        native_limit: u64,
    ) -> anyhow::Result<String> {
        self.refresh_authority(storage, scope)?;
        for attempt in 0..2 {
            let q = self.request(storage, scope, client, channel, crate::time::unix_timestamp)?;
            let response = crate::network::v3_check(
                &self.service,
                &json!({"selection_protocol":3,"request":q}),
            )?;
            let result = self.accept_response(
                storage,
                scope,
                client,
                &q,
                &response,
                native_limit,
                crate::time::unix_timestamp,
            );
            match result {
                Err(e) if attempt == 0 && e.downcast_ref::<Error>() == Some(&Error::Conflict) => {
                    continue
                }
                other => return other,
            }
        }
        Err(Error::Conflict.into())
    }

    pub(super) fn accept_response(
        &self,
        storage: &Path,
        scope: &ReleaseScope,
        client: &str,
        request: &Value,
        response: &[u8],
        native_limit: u64,
        sample: impl Fn() -> u64,
    ) -> anyhow::Result<String> {
        let response = super::wire::CheckResponse::parse(response)?;
        let (trust, delegation) = response.authority()?;
        self.learn(storage, scope, &trust, &delegation, &sample)?;
        let (statement, selection) = response.content()?;
        self.accept(
            storage,
            scope,
            client,
            request,
            &statement,
            &selection,
            native_limit,
            sample,
        )
    }
}
