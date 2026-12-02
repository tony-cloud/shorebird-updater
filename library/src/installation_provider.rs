use crate::c_api::engine::ShorebirdInstallationKeyProviderV3;
use anyhow::{ensure, Context, Result};
use std::sync::Mutex;
use std::{cell::Cell, ffi::CStr};

// Registration requires thread-safe, process-lifetime host callbacks and context.
// Rust never dereferences user_data.
unsafe impl Send for ShorebirdInstallationKeyProviderV3 {}

static PROVIDER: Mutex<Option<ShorebirdInstallationKeyProviderV3>> = Mutex::new(None);

pub(crate) fn registered() -> bool {
    PROVIDER
        .lock()
        .expect("installation provider lock poisoned")
        .is_some()
}

pub(crate) fn get() -> Result<ShorebirdInstallationKeyProviderV3> {
    PROVIDER
        .lock()
        .expect("installation provider lock poisoned")
        .context("key_unavailable")
}

#[cfg(any(test, feature = "test-hooks"))]
pub(crate) fn reset() {
    *PROVIDER
        .lock()
        .expect("installation provider lock poisoned") = None;
}

thread_local! {
    static IN_OPERATION: Cell<bool> = const { Cell::new(false) };
}

pub(crate) struct Operation;
impl Operation {
    pub(crate) fn enter() -> Result<Self> {
        ensure!(
            !IN_OPERATION.with(|state| state.replace(true)),
            "key_operation_in_progress"
        );
        Ok(Self)
    }
}
impl Drop for Operation {
    fn drop(&mut self) {
        IN_OPERATION.with(|state| state.set(false));
    }
}

pub(crate) struct Secret(pub [u8; 32]);
impl Drop for Secret {
    fn drop(&mut self) {
        crate::encrypted_patch::wipe(&mut self.0);
    }
}

impl ShorebirdInstallationKeyProviderV3 {
    pub(crate) fn point(self, create: bool) -> Result<[u8; 65]> {
        let mut point = [0; 65];
        crate::admission::grant()?;
        let ok =
            unsafe { (self.public_point.unwrap())(self.user_data, create, point.as_mut_ptr()) };
        crate::admission::grant()?;
        ensure!(ok, "key_unavailable");
        Ok(point)
    }

    pub(crate) fn sign(self, message: &[u8]) -> Result<[u8; 64]> {
        let mut proof = [0; 64];
        crate::admission::grant()?;
        let ok = unsafe {
            (self.sign_proof.unwrap())(
                self.user_data,
                message.as_ptr(),
                message.len(),
                proof.as_mut_ptr(),
            )
        };
        crate::admission::grant()?;
        ensure!(ok, "key_unavailable");
        Ok(proof)
    }

    pub(crate) fn read(self, handle: &CStr) -> Result<Option<Secret>> {
        let mut key = Secret([0; 32]);
        crate::admission::grant()?;
        let ok = unsafe {
            (self.read_key.unwrap())(self.user_data, handle.as_ptr(), key.0.as_mut_ptr())
        };
        crate::admission::grant()?;
        Ok(ok.then_some(key))
    }

    pub(crate) fn write(self, handle: &CStr, key: &Secret) -> Result<()> {
        crate::admission::grant()?;
        let ok =
            unsafe { (self.write_key.unwrap())(self.user_data, handle.as_ptr(), key.0.as_ptr()) };
        crate::admission::grant()?;
        ensure!(ok, "key_unavailable");
        Ok(())
    }

    fn identity(&self) -> Option<[usize; 6]> {
        Some([
            self.user_data as usize,
            self.public_point? as usize,
            self.sign_proof? as usize,
            self.read_key? as usize,
            self.write_key? as usize,
            self.delete_key? as usize,
        ])
    }
}

pub(crate) fn register(table: ShorebirdInstallationKeyProviderV3) -> bool {
    let Some(identity) = table.identity() else {
        return false;
    };
    crate::config::with_config_mut(|config| {
        let mut provider = PROVIDER
            .lock()
            .expect("installation provider lock poisoned");
        if let Some(existing) = *provider {
            return existing.identity() == Some(identity);
        }
        if config.is_some() {
            return false;
        }
        *provider = Some(table);
        true
    })
}
