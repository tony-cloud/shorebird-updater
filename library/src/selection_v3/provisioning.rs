//! Root-authorized installation enrollment and grant-scoped key provisioning.
use super::{challenge, digest, encode, parse, same, shape, string, Selection};
use crate::{
    c_api::engine::ShorebirdInstallationKeyProviderV3,
    cache::UpdaterState,
    config::{self, UpdateConfig},
    encrypted_patch::wipe,
    installation_provider::{self, Operation, Secret},
    network::{self, V3Control},
    selection_v2::ReleaseScope,
    time::unix_timestamp,
};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use std::ffi::CString;

pub(super) struct Installed<'a> {
    pub config: &'a UpdateConfig,
    pub package: &'a super::installed::Package,
    pub scope: &'a ReleaseScope,
    pub client: String,
}

impl<'a> Installed<'a> {
    pub fn new(config: &'a UpdateConfig) -> Result<Self> {
        crate::admission::grant()?;
        ensure!(
            config.selection_protocol == 3,
            "Selection protocol 3 required"
        );
        Ok(Self {
            config,
            package: config
                .selection_package
                .as_deref()
                .context("Missing installed authority")?,
            scope: config
                .selection_scope
                .as_ref()
                .context("Missing installed scope")?,
            client: UpdaterState::read_client_id(&config.storage_dir, &config.release_version)?,
        })
    }

    pub fn refresh(&self) -> Result<()> {
        self.package
            .refresh_authority(&self.config.storage_dir, self.scope)
    }

    pub fn enrollment(&self, confirmation: Option<(&Value, &Value)>) -> Result<(Value, u64)> {
        crate::admission::grant()?;
        self.check_client()?;
        self.package.enrollment(
            &self.config.storage_dir,
            self.scope,
            &self.client,
            confirmation,
        )
    }

    fn check_client(&self) -> Result<()> {
        ensure!(
            UpdaterState::read_client_id(&self.config.storage_dir, &self.config.release_version)?
                == self.client,
            "Installation identity changed"
        );
        Ok(())
    }

    pub fn with_current<T>(
        &self,
        f: impl FnOnce(
            Option<Selection>,
            &mut super::journal::Observation<'_>,
            Option<&super::journal::BindingRecord>,
            u64,
        ) -> Result<T>,
    ) -> Result<T> {
        crate::admission::grant()?;
        self.check_client()?;
        self.package.with_current(
            &self.config.storage_dir,
            self.scope,
            &self.client,
            self.config.native_options.max_image_bytes,
            unix_timestamp,
            |current, now, binding, generation| {
                self.check_client()?;
                f(current, now, binding, generation)
            },
        )
    }

    pub fn current(&self) -> Result<(Option<Selection>, u64)> {
        self.with_current(|selection, time, _, _| Ok((selection, time.fresh()?)))
    }

    fn origin(&self) -> String {
        self.package.service.origin()
    }
}

pub(crate) fn begin_enrollment() -> Result<String> {
    let _operation = Operation::enter()?;
    let config = config::with_config(|c| Ok(c.clone()))?;
    let installed = Installed::new(&config)?;
    installed.refresh()?;
    let (mut context, _) = installed.enrollment(None)?;
    let provider = installation_provider::get()?;
    let point = provider.point(true)?;
    let id = challenge::installation_key_id(&point)?;
    ensure!(provider.point(false)? == point, "Installation key changed");
    ensure!(
        installed.enrollment(None)?.0 == context,
        "Installed authority changed"
    );
    context["installation_key_id"] = json!(id);
    context["public_key"] = json!(STANDARD.encode(point));
    Ok(serde_json::to_string(&context)?)
}

pub(crate) fn complete_enrollment(receipt: &[u8]) -> Result<()> {
    let _operation = Operation::enter()?;
    let receipt = parse(receipt, 8192, false)?;
    shape("binding-response", &receipt)?;
    let config = config::with_config(|c| Ok(c.clone()))?;
    let installed = Installed::new(&config)?;
    installed.refresh()?;
    let (context, _) = installed.enrollment(None)?;
    ensure!(
        same(&receipt, &context, &["generation", "delegation_sha256"]),
        "Binding receipt authority changed"
    );
    let provider = installation_provider::get()?;
    let point = provider.point(false)?;
    let id = challenge::installation_key_id(&point)?;
    ensure!(
        receipt["installation_key_id"] == id,
        "Binding receipt key mismatch"
    );
    let mut request = context.clone();
    request
        .as_object_mut()
        .expect("Enrollment context")
        .remove("delegation_sha256");
    request["version"] = json!(3);
    request["action"] = json!("enroll");
    request["epoch"] = json!("0");
    request["grant_sha256"] = Value::Null;
    request["installation_key_id"] = json!(id);
    request["requested_key_id"] = json!(id);
    let revalidate = || {
        let (current, _) = installed.enrollment(None)?;
        ensure!(current == context, "Installed authority changed");
        ensure!(provider.point(false)? == point, "Installation key changed");
        let (current, now) = installed.enrollment(None)?;
        ensure!(current == context, "Installed authority changed");
        Ok(now)
    };
    let (issued, proof) = prove(
        &installed,
        provider,
        &point,
        &request,
        string(&receipt["binding_revision"])?,
        revalidate,
    )?;
    let response = network::v3_control(
        &installed.package.service,
        V3Control::RedeemEnrollment,
        &proof,
    )?;
    challenge::verify_redemption(&response, &issued, &Value::Null)?;
    revalidate()?;
    installed.enrollment(Some((&context, &response)))?;
    Ok(())
}

fn prove(
    installed: &Installed<'_>,
    provider: ShorebirdInstallationKeyProviderV3,
    point: &[u8; 65],
    request: &Value,
    revision: &str,
    revalidate: impl Fn() -> Result<u64>,
) -> Result<(Value, Value)> {
    revalidate()?;
    let response = network::v3_control(&installed.package.service, V3Control::Challenge, request)?;
    let origin = installed.origin();
    let issued = challenge::verify_challenge(&response, request, &origin, revision, revalidate()?)?;
    let signature = provider.sign(&challenge::proof_message(issued)?)?;
    let redemption =
        json!({"version": 3, "challenge": issued, "proof": STANDARD.encode(signature)});
    challenge::verify_proof(&redemption, issued, point, revalidate()?)?;
    Ok((issued.clone(), redemption))
}

/// The stable identity permits equivalent selection refreshes. A native key
/// operation additionally binds the exact current delivery's authenticated bytes.
pub(super) fn matches_selection(expected: &Selection, current: &Selection, native: bool) -> bool {
    let expected = &expected.online.payload;
    let current = &current.online.payload;
    expected["grant_sha256"] == current["grant_sha256"]
        && (!native
            || same(
                &expected["delivery"],
                &current["delivery"],
                &["wire", "encryption"],
            ))
}

pub(super) fn key_revision(
    selected: &Selection,
    binding: Option<&super::journal::BindingRecord>,
) -> Result<u64> {
    let binding = binding.context("key_unavailable")?;
    ensure!(
        selected.online.payload["grant"]["installation_key_id"] == binding.installation_key_id,
        "key_unavailable"
    );
    Ok(binding.binding_revision)
}

pub(super) fn check_authorized(
    expected: &Selection,
    current: Option<&Selection>,
    now: u64,
    binding: Option<&super::journal::BindingRecord>,
    native: bool,
) -> Result<u64> {
    let current = current.context("No accepted grant")?;
    ensure!(
        current.status(now)? == "patch" && matches_selection(expected, current, native),
        "Installed authority changed"
    );
    key_revision(current, binding)
}

pub(super) fn check_point(
    installed: &Installed<'_>,
    selected: &Selection,
    native: bool,
) -> Result<u64> {
    let _operation = Operation::enter()?;
    let provider = installation_provider::get()?;
    let verify = || {
        installed.with_current(|current, time, binding, _| {
            check_authorized(selected, current.as_ref(), time.fresh()?, binding, native)
        })
    };
    let revision = verify()?;
    let point = provider.point(false)?;
    ensure!(
        selected.online.payload["grant"]["installation_key_id"]
            == challenge::installation_key_id(&point)?
            && verify()? == revision,
        "Installation binding changed"
    );
    Ok(revision)
}

#[derive(Debug)]
struct CachedGrantKeyMissing;

impl std::fmt::Display for CachedGrantKeyMissing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("key_unavailable")
    }
}

impl std::error::Error for CachedGrantKeyMissing {}

pub(super) struct GrantKey {
    pub secret: Secret,
    pub provisioned: bool,
}

pub(super) fn has_cached_grant_key(
    installed: &Installed<'_>,
    selected: &Selection,
) -> Result<bool> {
    match grant_key(installed, selected, selected.native(), false, || Ok(None)) {
        Ok(_) => Ok(true),
        Err(err) if err.is::<CachedGrantKeyMissing>() => Ok(false),
        Err(err) => Err(err),
    }
}

pub(super) fn grant_key(
    installed: &Installed<'_>,
    selected: &Selection,
    native: bool,
    provision: bool,
    staged_revision: impl Fn() -> Result<Option<u64>>,
) -> Result<GrantKey> {
    let _operation = Operation::enter()?;
    let provider = installation_provider::get()?;
    let selection = &selected.online.payload;
    let grant = &selection["grant"];
    let descriptor = &grant["descriptor"];
    let statement = &selected
        .statement
        .as_ref()
        .context("Missing independent approval")?
        .payload;
    let (action, requested) = if native {
        ("native-key", &selection["delivery"]["encryption"]["key_id"])
    } else {
        ("interpreter-key", &statement["artifact_key_id"])
    };
    let handle = CString::new(digest(&encode(&json!({
        "target_id": grant["target_id"],
        "client_id_hash": descriptor["scope"]["client_id_hash"],
        "installation_key_id": grant["installation_key_id"],
        "generation": grant["generation"],
        "epoch": descriptor["epoch"],
        "grant_sha256": selection["grant_sha256"],
        "statement_sha256": grant["statement_sha256"],
        "action": action,
        "requested_key_id": requested,
    }))?))?;
    let verify = || {
        let staged_revision = staged_revision()?;
        installed.with_current(|current, time, binding, _| {
            let now = time.fresh()?;
            let revision = check_authorized(selected, current.as_ref(), now, binding, native)?;
            ensure!(
                staged_revision.is_none_or(|expected| expected == revision),
                "Staged installation binding changed"
            );
            Ok((revision, now))
        })
    };
    let (revision, _) = verify()?;
    let point = provider.point(false)?;
    ensure!(
        grant["installation_key_id"] == challenge::installation_key_id(&point)?,
        "Installation key mismatch"
    );
    let revalidate = || {
        ensure!(verify()?.0 == revision, "Installation binding changed");
        ensure!(provider.point(false)? == point, "Installation key changed");
        let (current_revision, now) = verify()?;
        ensure!(current_revision == revision, "Installation binding changed");
        Ok(now)
    };
    revalidate()?;
    let cached = provider.read(&handle)?;
    revalidate()?;
    installed
        .package
        .observe_link_key(selected, cached.is_some());
    if let Some(secret) = cached {
        return Ok(GrantKey {
            secret,
            provisioned: false,
        });
    }
    ensure!(provision, CachedGrantKeyMissing);
    let request = json!({
        "version": 3,
        "action": action,
        "app_id": installed.config.app_id,
        "release_version": installed.config.release_version,
        "target_id": grant["target_id"],
        "client_id_hash": descriptor["scope"]["client_id_hash"],
        "installation_key_id": grant["installation_key_id"],
        "generation": grant["generation"],
        "epoch": descriptor["epoch"],
        "grant_sha256": selection["grant_sha256"],
        "requested_key_id": requested,
    });
    let (issued, proof) = prove(
        installed,
        provider,
        &point,
        &request,
        &revision.to_string(),
        revalidate,
    )?;
    let mut response =
        network::v3_control(&installed.package.service, V3Control::RedeemKey, &proof)?;
    let authority_after_response = verify();
    let validation = challenge::verify_redemption(&response, &issued, &grant["statement_sha256"]);
    let key = match response["key"].take() {
        Value::String(encoded) => {
            let mut encoded = encoded.into_bytes();
            let decode = STANDARD.decode(&encoded);
            wipe(&mut encoded);
            let mut raw = decode.map_err(|_| anyhow::anyhow!("malformed"))?;
            let mut key = Secret([0; 32]);
            if raw.len() != key.0.len() {
                wipe(&mut raw);
                anyhow::bail!("malformed");
            }
            key.0.copy_from_slice(&raw);
            wipe(&mut raw);
            key
        }
        _ => anyhow::bail!("malformed"),
    };
    authority_after_response?;
    validation?;
    // The service rechecks the backend assignment when it consumes the proof.
    // The device separately rechecks its durable grant before publishing bytes.
    revalidate()?;
    provider.write(&handle, &key)?;
    revalidate()?;
    installed.package.observe_link_key(selected, true);
    Ok(GrantKey {
        secret: key,
        provisioned: true,
    })
}
