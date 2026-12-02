//! OS-backed observations for installed package and deployment identities.

#[cfg(any(target_os = "android", test))]
mod android {
    pub(crate) const MAX_SIGNERS: usize = 32;

    #[derive(Default)]
    pub(super) enum Observation {
        #[default]
        Missing,
        Current(Vec<[u8; 32]>),
        Conflicting,
    }

    impl Observation {
        pub(super) fn bind(&mut self, signers: &[[u8; 32]]) -> bool {
            if signers.is_empty() || signers.len() > MAX_SIGNERS {
                *self = Self::Conflicting;
                return false;
            }
            let mut current = signers.to_vec();
            current.sort_unstable();
            current.dedup();
            match self {
                Self::Missing => *self = Self::Current(current),
                Self::Current(existing) if *existing == current => {}
                _ => {
                    *self = Self::Conflicting;
                    return false;
                }
            }
            true
        }

        pub(super) fn signers(&self) -> Result<Vec<String>, String> {
            match self {
                Self::Missing => Err("installed Android signer set missing".into()),
                Self::Current(signers) => Ok(signers.iter().map(hex::encode).collect()),
                Self::Conflicting => {
                    Err("installed Android signer set invalid or conflicting".into())
                }
            }
        }
    }

    #[cfg(target_os = "android")]
    pub(super) static OBSERVED: std::sync::Mutex<Observation> =
        std::sync::Mutex::new(Observation::Missing);
}

#[cfg(target_os = "android")]
pub(crate) use android::MAX_SIGNERS as MAX_ANDROID_SIGNERS;

#[cfg(target_os = "android")]
pub(crate) fn bind_android_signers(signers: &[[u8; 32]]) -> bool {
    android::OBSERVED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .bind(signers)
}

#[cfg(target_os = "android")]
pub(crate) fn android_signers() -> Result<Vec<String>, String> {
    android::OBSERVED
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .signers()
}

#[cfg(target_os = "linux")]
pub(crate) mod linux_deployment;

pub(crate) fn valid_macos_team_id(team: &str) -> bool {
    team.len() == 10
        && team
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
}

#[cfg(target_os = "macos")]
pub(crate) use macos::{
    running_team_id as macos_running_team_id,
    verify_policy_resource as verify_macos_policy_resource,
    verify_scope_resource as verify_macos_scope_resource,
};

#[cfg(target_os = "macos")]
mod macos {
    use super::valid_macos_team_id;
    use crate::admission::MacPolicyResource;
    use crate::integrity::IntegrityFailure;
    use crate::security::CompiledPolicy;
    use std::ffi::{c_char, c_void, CStr, CString, OsStr};
    use std::io::Read;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Component, Path, PathBuf};
    use std::ptr;

    type OSStatus = i32;
    type CFTypeRef = *const c_void;

    #[link(name = "Security", kind = "framework")]
    extern "C" {
        fn SecCodeCopySelf(flags: u32, code: *mut CFTypeRef) -> OSStatus;
        fn SecCodeCheckValidity(code: CFTypeRef, flags: u32, requirement: CFTypeRef) -> OSStatus;
        fn SecCodeCopyStaticCode(
            code: CFTypeRef,
            flags: u32,
            static_code: *mut CFTypeRef,
        ) -> OSStatus;
        fn SecCodeCopyPath(code: CFTypeRef, flags: u32, path: *mut CFTypeRef) -> OSStatus;
        fn SecStaticCodeCreateWithPath(
            path: CFTypeRef,
            flags: u32,
            static_code: *mut CFTypeRef,
        ) -> OSStatus;
        fn SecStaticCodeCheckValidity(
            code: CFTypeRef,
            flags: u32,
            requirement: CFTypeRef,
        ) -> OSStatus;
        fn SecCodeValidateFileResource(
            code: CFTypeRef,
            relative_path: CFTypeRef,
            file_data: CFTypeRef,
            flags: u32,
        ) -> OSStatus;
        fn SecCodeCopySigningInformation(
            code: CFTypeRef,
            flags: u32,
            information: *mut CFTypeRef,
        ) -> OSStatus;
        fn SecRequirementCreateWithString(
            text: CFTypeRef,
            flags: u32,
            requirement: *mut CFTypeRef,
        ) -> OSStatus;
        static kSecCodeInfoMainExecutable: CFTypeRef;
        static kSecCodeInfoPList: CFTypeRef;
        static kSecCodeInfoTeamIdentifier: CFTypeRef;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFDictionaryGetValue(dict: CFTypeRef, key: CFTypeRef) -> CFTypeRef;
        fn CFDictionaryGetTypeID() -> usize;
        fn CFDataCreate(allocator: CFTypeRef, bytes: *const u8, size: isize) -> CFTypeRef;
        fn CFBundleCreate(allocator: CFTypeRef, url: CFTypeRef) -> CFTypeRef;
        fn CFBundleCopyResourcesDirectoryURL(bundle: CFTypeRef) -> CFTypeRef;
        fn CFBundleCopySupportFilesDirectoryURL(bundle: CFTypeRef) -> CFTypeRef;
        fn CFGetTypeID(value: CFTypeRef) -> usize;
        fn CFStringGetTypeID() -> usize;
        fn CFStringGetLength(string: CFTypeRef) -> isize;
        fn CFStringGetCString(
            string: CFTypeRef,
            buffer: *mut c_char,
            size: isize,
            encoding: u32,
        ) -> u8;
        fn CFStringCreateWithCString(
            allocator: CFTypeRef,
            text: *const c_char,
            encoding: u32,
        ) -> CFTypeRef;
        fn CFStringCreateWithFileSystemRepresentation(
            allocator: CFTypeRef,
            text: *const c_char,
        ) -> CFTypeRef;
        fn CFStringGetFileSystemRepresentation(
            string: CFTypeRef,
            buffer: *mut c_char,
            size: isize,
        ) -> u8;
        fn CFURLGetTypeID() -> usize;
        fn CFURLCreateFromFileSystemRepresentation(
            allocator: CFTypeRef,
            buffer: *const u8,
            length: isize,
            is_directory: u8,
        ) -> CFTypeRef;
        fn CFURLGetFileSystemRepresentation(
            url: CFTypeRef,
            resolve_against_base: u8,
            buffer: *mut u8,
            max_length: isize,
        ) -> u8;
        fn CFRelease(value: CFTypeRef);
    }

    const SIGNING_INFORMATION: u32 = 1 << 1;
    const CHECK_NESTED_CODE: u32 = 1 << 3;
    const STRICT_VALIDATE: u32 = 1 << 4;
    const RESTRICT_SYMLINKS: u32 = 1 << 7;
    const UTF8: u32 = 0x0800_0100;

    struct Owned(CFTypeRef);

    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Owned wraps one reference from a Copy/Create call.
                unsafe { CFRelease(self.0) };
            }
        }
    }

    fn copy_running_code() -> Result<Owned, String> {
        let mut code = ptr::null();
        // SAFETY: code is a writable destination for the owned reference.
        let status = unsafe { SecCodeCopySelf(0, &mut code) };
        let code = Owned(code);
        if status != 0 || code.0.is_null() {
            return Err(format!("SecCodeCopySelf failed ({status})"));
        }
        Ok(code)
    }

    fn requirement_text(team: &str) -> Result<CString, String> {
        if !valid_macos_team_id(team) {
            return Err("invalid team identifier".into());
        }
        // Apple-processed Mac App Store signatures may use Apple's leaf.
        // The caller also matches the sealed TeamIdentifier to the signed pins.
        CString::new(format!(
            r#"anchor apple generic and (certificate leaf[subject.OU] = "{team}" or certificate leaf[field.1.2.840.113635.100.6.1.9] exists)"#
        ))
        .map_err(|_| "invalid Apple team requirement".into())
    }

    fn team_requirement(team: &str) -> Result<Owned, String> {
        let text = requirement_text(team)?;
        // SAFETY: text is a live NUL-terminated UTF-8 string. The default
        // allocator creates a separately owned CoreFoundation reference.
        let text = Owned(unsafe { CFStringCreateWithCString(ptr::null(), text.as_ptr(), UTF8) });
        if text.0.is_null() {
            return Err("cannot create Apple team requirement text".into());
        }
        let mut requirement = ptr::null();
        // SAFETY: text is a live CFString and requirement is writable.
        let status = unsafe { SecRequirementCreateWithString(text.0, 0, &mut requirement) };
        let requirement = Owned(requirement);
        if status != 0 || requirement.0.is_null() {
            return Err(format!("cannot compile Apple team requirement ({status})"));
        }
        Ok(requirement)
    }

    fn check_dynamic_code(
        code: &Owned,
        requirement: Option<&Owned>,
    ) -> Result<(), IntegrityFailure> {
        let requirement = requirement.map_or(ptr::null(), |requirement| requirement.0);
        // SAFETY: code and any supplied requirement are live Security framework objects.
        let status = unsafe { SecCodeCheckValidity(code.0, 0, requirement) };
        if status != 0 {
            return Err(signature_failure("running code signature", status));
        }
        Ok(())
    }

    fn copy_static_code(code: &Owned) -> Result<Owned, String> {
        let mut static_code = ptr::null();
        // SAFETY: code is live and static_code receives the owned reference.
        let status = unsafe { SecCodeCopyStaticCode(code.0, 0, &mut static_code) };
        let static_code = Owned(static_code);
        if status != 0 || static_code.0.is_null() {
            return Err(format!("SecCodeCopyStaticCode failed ({status})"));
        }
        Ok(static_code)
    }

    fn signing_information(code: &Owned) -> Result<Owned, String> {
        let mut info = ptr::null();
        // SAFETY: code is live and info receives the owned dictionary.
        let status =
            unsafe { SecCodeCopySigningInformation(code.0, SIGNING_INFORMATION, &mut info) };
        let info = Owned(info);
        if status != 0 || info.0.is_null() {
            return Err(format!("SecCodeCopySigningInformation failed ({status})"));
        }
        Ok(info)
    }

    fn sealed_team_id(info: &Owned) -> Result<Option<String>, String> {
        // SAFETY: info is a live dictionary and holds the team value until
        // extraction finishes. The type and length are checked before decoding.
        let team = unsafe {
            let value = CFDictionaryGetValue(info.0, kSecCodeInfoTeamIdentifier);
            if value.is_null() {
                return Ok(None);
            }
            if CFGetTypeID(value) != CFStringGetTypeID() || CFStringGetLength(value) != 10 {
                return Err("invalid team identifier".into());
            }
            let mut bytes = [0 as c_char; 11];
            if CFStringGetCString(value, bytes.as_mut_ptr(), bytes.len() as isize, UTF8) == 0 {
                return Err("invalid team identifier".into());
            }
            CStr::from_ptr(bytes.as_ptr())
                .to_str()
                .map_err(|_| "invalid team identifier")?
                .to_owned()
        };
        Ok(Some(team))
    }

    fn url_path(url: CFTypeRef) -> Result<PathBuf, String> {
        let mut bytes = [0; libc::PATH_MAX as usize];
        // SAFETY: callers keep the URL's owner alive. The CoreFoundation type
        // is checked before converting the URL into the writable buffer.
        let converted = unsafe {
            !url.is_null()
                && CFGetTypeID(url) == CFURLGetTypeID()
                && CFURLGetFileSystemRepresentation(
                    url,
                    1,
                    bytes.as_mut_ptr(),
                    bytes.len() as isize,
                ) != 0
        };
        if !converted {
            return Err("invalid code identity path".into());
        }
        let path = CStr::from_bytes_until_nul(&bytes).map_err(|_| "invalid code identity path")?;
        let path = PathBuf::from(std::ffi::OsStr::from_bytes(path.to_bytes()));
        if !path.is_absolute() {
            return Err("code identity path is not absolute".into());
        }
        Ok(path)
    }

    fn canonical_url_path(url: CFTypeRef) -> Result<PathBuf, String> {
        url_path(url)?
            .canonicalize()
            .map_err(|_| "cannot resolve code identity path".into())
    }

    fn static_code_path(static_code: &Owned) -> Result<PathBuf, String> {
        let mut url = ptr::null();
        // SAFETY: static_code is live and url receives the owned reference.
        let status = unsafe { SecCodeCopyPath(static_code.0, 0, &mut url) };
        let url = Owned(url);
        if status != 0 || url.0.is_null() {
            return Err(format!("SecCodeCopyPath failed ({status})"));
        }
        canonical_url_path(url.0)
    }

    fn main_executable(info: &Owned) -> Result<PathBuf, String> {
        // SAFETY: info is a live dictionary and retains the URL through conversion.
        let executable = unsafe { CFDictionaryGetValue(info.0, kSecCodeInfoMainExecutable) };
        canonical_url_path(executable)
    }

    fn static_bundle_root(static_code: &Owned, info: &Owned) -> Result<PathBuf, IntegrityFailure> {
        let unavailable = IntegrityFailure::PackageIdentityUnavailable;
        let root = static_code_path(static_code).map_err(unavailable)?;
        let executable = main_executable(info).map_err(unavailable)?;
        let running = std::env::current_exe()
            .and_then(|path| path.canonicalize())
            .map_err(|_| unavailable("cannot resolve the running executable".into()))?;
        if root.extension().is_none_or(|extension| extension != "app")
            || !root.is_dir()
            || executable.parent() != Some(root.join("Contents/MacOS").as_path())
            || executable != running
        {
            return Err(IntegrityFailure::PackageIdentityMismatch);
        }
        Ok(root)
    }

    fn signature_failure(operation: &str, status: OSStatus) -> IntegrityFailure {
        match status {
            // Security.framework reports invalid code, failed requirements,
            // and failed resource seals as signature violations.
            -67062 | -67061 | -67057 | -67056 | -67055 | -67054 | -67053 | -67050 | -67045
            | -67034 | -67023 | -67022 | -67016 | -67013 | -67007 | -67003 => {
                IntegrityFailure::PackageIdentityMismatch
            }
            _ => IntegrityFailure::PackageIdentityUnavailable(format!("{operation} ({status})")),
        }
    }

    fn check_static_code(
        code: &Owned,
        requirement: Option<&Owned>,
    ) -> Result<(), IntegrityFailure> {
        let requirement = requirement.map_or(ptr::null(), |requirement| requirement.0);
        // SAFETY: code and any supplied requirement are live Security framework objects.
        let status = unsafe {
            SecStaticCodeCheckValidity(
                code.0,
                CHECK_NESTED_CODE | STRICT_VALIDATE | RESTRICT_SYMLINKS,
                requirement,
            )
        };
        if status != 0 {
            return Err(signature_failure(
                "installed app signature or resource seal",
                status,
            ));
        }
        Ok(())
    }

    struct StaticBundle {
        code: Owned,
        info: Owned,
        path: PathBuf,
    }

    fn verified_running_bundle() -> Result<Option<(String, StaticBundle)>, IntegrityFailure> {
        let unavailable = IntegrityFailure::PackageIdentityUnavailable;
        let code = copy_running_code().map_err(unavailable)?;
        check_dynamic_code(&code, None)?;
        let dynamic_info = signing_information(&code).map_err(unavailable)?;
        let Some(team) = sealed_team_id(&dynamic_info).map_err(unavailable)? else {
            return Ok(None);
        };
        let requirement = team_requirement(&team).map_err(unavailable)?;
        check_dynamic_code(&code, Some(&requirement))?;

        let static_code = copy_static_code(&code).map_err(unavailable)?;
        let info = signing_information(&static_code).map_err(unavailable)?;
        let path = static_bundle_root(&static_code, &info)?;
        check_static_code(&static_code, Some(&requirement))?;
        if sealed_team_id(&info).map_err(unavailable)?.as_deref() != Some(team.as_str()) {
            return Err(IntegrityFailure::PackageIdentityMismatch);
        }
        Ok(Some((
            team,
            StaticBundle {
                code: static_code,
                info,
                path,
            },
        )))
    }

    /// The sealed TeamIdentifier after dynamic Apple/team authorization and
    /// strict static validation of the running application's bundle.
    pub(crate) fn running_team_id() -> Result<Option<String>, IntegrityFailure> {
        verified_running_bundle().map(|bundle| bundle.map(|(team, _)| team))
    }

    fn canonical_locator_path(path: &Path) -> Result<PathBuf, String> {
        if !path.is_absolute() {
            return Err("installed resource locator is not absolute".into());
        }
        path.canonicalize()
            .map_err(|_| "cannot resolve the installed resource locator".into())
    }

    fn canonical_locator(locator: &MacPolicyResource) -> Result<MacPolicyResource, String> {
        Ok(MacPolicyResource {
            owner_bundle: canonical_locator_path(&locator.owner_bundle)?,
            selected_executable: canonical_locator_path(&locator.selected_executable)?,
            yaml_path: canonical_locator_path(&locator.yaml_path)?,
        })
    }

    fn bundle_url(path: &Path) -> Result<Owned, String> {
        let bytes = path.as_os_str().as_bytes();
        // SAFETY: path contains a live byte slice of the supplied length.
        let url = Owned(unsafe {
            CFURLCreateFromFileSystemRepresentation(
                ptr::null(),
                bytes.as_ptr(),
                bytes.len() as isize,
                1,
            )
        });
        if url.0.is_null() {
            return Err("cannot create the approved bundle URL".into());
        }
        Ok(url)
    }

    fn open_nested_framework(root: &Path, owner: &Path) -> Result<StaticBundle, IntegrityFailure> {
        let unavailable = IntegrityFailure::PackageIdentityUnavailable;
        // Only the direct framework slot is part of the accepted loader layout.
        let frameworks = root.join("Contents/Frameworks");
        if owner.parent() != Some(frameworks.as_path())
            || owner
                .extension()
                .is_none_or(|extension| extension != "framework")
            || !owner.is_dir()
        {
            return Err(IntegrityFailure::PackageIdentityMismatch);
        }
        let url = bundle_url(owner).map_err(unavailable)?;
        let mut code = ptr::null();
        // SAFETY: url is live and code receives the owned reference.
        let status = unsafe { SecStaticCodeCreateWithPath(url.0, 0, &mut code) };
        let code = Owned(code);
        if status != 0 || code.0.is_null() {
            return Err(unavailable(format!(
                "cannot open the nested code owner ({status})"
            )));
        }
        let code_path = static_code_path(&code).map_err(unavailable)?;
        if code_path != owner && code_path.parent() != Some(owner.join("Versions").as_path()) {
            return Err(IntegrityFailure::PackageIdentityMismatch);
        }
        // Outer strict nested validation established this framework's signed
        // requirement. Check its executable and resource seal before using it.
        check_static_code(&code, None)?;
        let info = signing_information(&code).map_err(unavailable)?;
        Ok(StaticBundle {
            code,
            info,
            path: owner.to_owned(),
        })
    }

    fn signed_assets_name(info: &Owned) -> Result<PathBuf, String> {
        let mut bytes = [0 as c_char; libc::PATH_MAX as usize];
        // SAFETY: info is live and holds the sealed plist and its values.
        // The fixed key is a C string. We check types before using them.
        unsafe {
            let plist = CFDictionaryGetValue(info.0, kSecCodeInfoPList);
            if plist.is_null() || CFGetTypeID(plist) != CFDictionaryGetTypeID() {
                return Err("installed owner has no signed property list".into());
            }
            let key = Owned(CFStringCreateWithCString(
                ptr::null(),
                c"FLTAssetsPath".as_ptr(),
                UTF8,
            ));
            if key.0.is_null() {
                return Err("cannot create the signed asset key".into());
            }
            let assets = CFDictionaryGetValue(plist, key.0);
            if assets.is_null() {
                return Ok("flutter_assets".into());
            }
            if CFGetTypeID(assets) != CFStringGetTypeID()
                || CFStringGetFileSystemRepresentation(
                    assets,
                    bytes.as_mut_ptr(),
                    bytes.len() as isize,
                ) == 0
            {
                return Err("invalid signed asset path".into());
            }
        }
        // SAFETY: successful CoreFoundation conversion supplies a final NUL.
        let bytes = unsafe { CStr::from_ptr(bytes.as_ptr()) }.to_bytes();
        let path = PathBuf::from(OsStr::from_bytes(bytes));
        if path.as_os_str().is_empty()
            || path
                .components()
                .any(|part| !matches!(part, Component::Normal(_)))
        {
            return Err("invalid signed asset path".into());
        }
        Ok(path)
    }

    fn policy_resource_owner(
        locator: &MacPolicyResource,
    ) -> Result<(StaticBundle, PathBuf), IntegrityFailure> {
        let (_, root) =
            verified_running_bundle()?.ok_or(IntegrityFailure::PackageIdentityMismatch)?;
        let owner = if locator.owner_bundle == root.path {
            root
        } else {
            open_nested_framework(&root.path, &locator.owner_bundle)?
        };
        let sealed_assets = selected_sealed_assets_path(&owner, locator)?;
        Ok((owner, sealed_assets))
    }

    fn selected_sealed_assets_path(
        owner: &StaticBundle,
        locator: &MacPolicyResource,
    ) -> Result<PathBuf, IntegrityFailure> {
        let unavailable = IntegrityFailure::PackageIdentityUnavailable;
        if main_executable(&owner.info).map_err(unavailable)? != locator.selected_executable
            || !locator.selected_executable.starts_with(&owner.path)
            || !locator.selected_executable.is_file()
        {
            return Err(IntegrityFailure::PackageIdentityMismatch);
        }

        let url = bundle_url(&owner.path).map_err(unavailable)?;
        // SAFETY: url describes a real bundle directory and remains live.
        let bundle = Owned(unsafe { CFBundleCreate(ptr::null(), url.0) });
        if bundle.0.is_null() {
            return Err(unavailable(
                "cannot open the installed resource bundle".into(),
            ));
        }
        // SAFETY: bundle is live and the Copy calls return owned URLs.
        let support_url = Owned(unsafe { CFBundleCopySupportFilesDirectoryURL(bundle.0) });
        let resources_url = Owned(unsafe { CFBundleCopyResourcesDirectoryURL(bundle.0) });
        let logical_base = url_path(support_url.0).map_err(unavailable)?;
        let logical_resources = url_path(resources_url.0).map_err(unavailable)?;
        let base = canonical_locator_path(&logical_base).map_err(unavailable)?;
        let resources = canonical_locator_path(&logical_resources).map_err(unavailable)?;
        let assets_name = signed_assets_name(&owner.info).map_err(unavailable)?;
        let assets = canonical_locator_path(&resources.join(assets_name)).map_err(unavailable)?;
        let expected_yaml = assets.join("shorebird.yaml");
        if !base.starts_with(&owner.path)
            || !resources.starts_with(&base)
            || !assets.starts_with(&resources)
            || locator.yaml_path != expected_yaml
            || !locator.yaml_path.is_file()
        {
            return Err(IntegrityFailure::PackageIdentityMismatch);
        }
        // The seal names Resources/... in a framework, even when that
        // directory resolves to Versions/Current/Resources on disk.
        let relative_resources = logical_resources
            .strip_prefix(&logical_base)
            .map_err(|_| IntegrityFailure::PackageIdentityMismatch)?;
        let relative_assets = assets
            .strip_prefix(&resources)
            .map_err(|_| IntegrityFailure::PackageIdentityMismatch)?;
        if relative_resources.as_os_str().is_empty() || relative_assets.as_os_str().is_empty() {
            return Err(IntegrityFailure::PackageIdentityMismatch);
        }
        Ok(relative_resources.join(relative_assets))
    }

    fn check_resource_bytes(
        code: &Owned,
        relative: &Path,
        bytes: &[u8],
    ) -> Result<(), IntegrityFailure> {
        let unavailable = IntegrityFailure::PackageIdentityUnavailable;
        if relative.as_os_str().is_empty() {
            return Err(IntegrityFailure::PackageIdentityMismatch);
        }
        let relative = CString::new(relative.as_os_str().as_bytes())
            .map_err(|_| unavailable("invalid resource path".into()))?;
        // SAFETY: relative is a live filesystem C string and bytes is the
        // exact provided buffer. CoreFoundation owns a copy of each value.
        let (relative, data) = unsafe {
            let name = Owned(CFStringCreateWithFileSystemRepresentation(
                ptr::null(),
                relative.as_ptr(),
            ));
            let data = Owned(CFDataCreate(
                ptr::null(),
                bytes.as_ptr(),
                bytes.len() as isize,
            ));
            (name, data)
        };
        if relative.0.is_null() || data.0.is_null() {
            return Err(unavailable(
                "cannot represent the installed resource".into(),
            ));
        }
        // SAFETY: code, relative, and data remain live during the check.
        let status = unsafe { SecCodeValidateFileResource(code.0, relative.0, data.0, 0) };
        if status != 0 {
            return Err(signature_failure(
                "installed resource seal verification",
                status,
            ));
        }
        Ok(())
    }

    pub(crate) fn verify_policy_resource(
        policy: &CompiledPolicy,
        locator: &MacPolicyResource,
        bytes: &[u8],
    ) -> Result<MacPolicyResource, IntegrityFailure> {
        let unavailable = IntegrityFailure::PackageIdentityUnavailable;
        let locator = canonical_locator(locator).map_err(unavailable)?;
        #[cfg(test)]
        if crate::integrity::tests::uses_synthetic_deployment(policy) {
            return match std::fs::read(&locator.yaml_path) {
                Ok(installed) if installed == bytes => Ok(locator),
                _ => Err(IntegrityFailure::PackageIdentityMismatch),
            };
        }
        let _ = policy;
        let (owner, sealed_assets) = policy_resource_owner(&locator)?;
        check_resource_bytes(&owner.code, &sealed_assets.join("shorebird.yaml"), bytes)?;
        Ok(locator)
    }

    pub(crate) fn verify_scope_resource(
        policy: &CompiledPolicy,
        locator: &MacPolicyResource,
        supplied: Option<&[u8]>,
    ) -> Result<bool, IntegrityFailure> {
        let unavailable = IntegrityFailure::PackageIdentityUnavailable;
        let scope_name = format!(
            "shorebird_release_scope_macos_{}.json",
            crate::config::current_arch()
        );
        let path = locator.yaml_path.with_file_name(&scope_name);
        #[cfg(test)]
        if crate::integrity::tests::uses_synthetic_deployment(policy) {
            return Ok(
                std::fs::read(path).is_ok_and(|installed| supplied == Some(installed.as_slice()))
            );
        }
        let _ = policy;
        let (owner, sealed_assets) = policy_resource_owner(locator)?;
        let actual = match std::fs::symlink_metadata(&path) {
            Ok(entry) => entry,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(_) => return Err(unavailable("cannot inspect the installed scope".into())),
        };
        if !actual.is_file() {
            return Err(IntegrityFailure::PackageIdentityMismatch);
        }
        let mut installed = Vec::new();
        let limit = crate::selection_v2::MAX_JSON;
        std::fs::File::open(&path)
            .and_then(|file| file.take((limit + 1) as u64).read_to_end(&mut installed))
            .map_err(|_| unavailable("cannot read the installed scope".into()))?;
        if installed.len() > limit {
            return Ok(false);
        }
        check_resource_bytes(&owner.code, &sealed_assets.join(scope_name), &installed)?;
        Ok(supplied == Some(installed.as_slice()))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::fs;
        use std::os::unix::fs::symlink;
        use std::process::Command;

        fn sign_bundle(path: &Path) {
            let signed = Command::new("/usr/bin/codesign")
                .args(["--force", "--sign", "-", "--timestamp=none"])
                .arg(path)
                .output()
                .unwrap();
            assert!(
                signed.status.success(),
                "{}",
                String::from_utf8_lossy(&signed.stderr)
            );
        }

        #[test]
        fn apple_team_requirement_accepts_only_safe_team_literals() {
            let text = requirement_text("ABCDE12345").unwrap();
            assert_eq!(
                text.to_str().unwrap(),
                r#"anchor apple generic and (certificate leaf[subject.OU] = "ABCDE12345" or certificate leaf[field.1.2.840.113635.100.6.1.9] exists)"#
            );
            for invalid in [
                "ABC",
                "abcde12345",
                "ABCDE12345\0",
                "ABCDE\0XXXX",
                "ABC\"ABCDE1",
            ] {
                assert!(requirement_text(invalid).is_err(), "{invalid:?}");
            }
        }

        #[test]
        fn native_apple_requirement_compiles_and_refuses_the_ad_hoc_runner() {
            let code = copy_running_code().unwrap();
            let requirement = team_requirement("ABCDE12345").unwrap();
            let result = check_dynamic_code(&code, Some(&requirement));
            assert_eq!(result, Err(IntegrityFailure::PackageIdentityMismatch));
        }

        #[test]
        fn static_self_enforces_the_resource_seal() {
            const CHILD_ROOT: &str = "SHOREBIRD_TEST_SIGNED_RESOURCE_BUNDLE";
            const CHILD_TAMPERED: &str = "SHOREBIRD_TEST_SIGNED_RESOURCE_TAMPERED";
            if let Some(root) = std::env::var_os(CHILD_ROOT) {
                let path = PathBuf::from(root);
                let code = copy_running_code().unwrap();
                check_dynamic_code(&code, None).unwrap();
                let static_code = copy_static_code(&code).unwrap();
                let info = signing_information(&static_code).unwrap();
                assert_eq!(static_bundle_root(&static_code, &info).unwrap(), path,);
                let checked = check_static_code(&static_code, None);
                if std::env::var_os(CHILD_TAMPERED).is_some() {
                    assert_eq!(checked, Err(IntegrityFailure::PackageIdentityMismatch));
                } else {
                    checked.unwrap();
                    let owner = StaticBundle {
                        code: static_code,
                        info,
                        path: path.clone(),
                    };
                    let mut locator = MacPolicyResource {
                        owner_bundle: path.clone(),
                        selected_executable: path.join("Contents/MacOS/Fixture"),
                        yaml_path: path.join("Contents/Resources/flutter_assets/shorebird.yaml"),
                    };
                    let sealed_assets = selected_sealed_assets_path(&owner, &locator).unwrap();
                    let sealed_yaml = sealed_assets.join("shorebird.yaml");
                    check_resource_bytes(&owner.code, &sealed_yaml, b"sealed resource").unwrap();
                    assert_eq!(
                        check_resource_bytes(
                            &owner.code,
                            &sealed_yaml,
                            b"alternate signed YAML bytes"
                        ),
                        Err(IntegrityFailure::PackageIdentityMismatch)
                    );

                    let original_yaml = locator.yaml_path.clone();
                    locator.yaml_path = original_yaml.with_file_name("decoy.yaml");
                    assert!(selected_sealed_assets_path(&owner, &locator).is_err());
                    locator.yaml_path = original_yaml;
                    locator.selected_executable = path.join("Contents/MacOS/Decoy");
                    assert!(selected_sealed_assets_path(&owner, &locator).is_err());
                }
                return;
            }

            let fixture = tempfile::tempdir().unwrap();
            let root = fixture.path().canonicalize().unwrap().join("Fixture.app");
            let macos = root.join("Contents/MacOS");
            let resources = root.join("Contents/Resources/flutter_assets");
            fs::create_dir_all(&macos).unwrap();
            fs::create_dir_all(&resources).unwrap();
            fs::write(
                root.join("Contents/Info.plist"),
                br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>Fixture</string>
<key>CFBundleIdentifier</key><string>dev.shorebird.static-code-fixture</string>
<key>CFBundleName</key><string>Fixture</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>1</string>
</dict></plist>"#,
            )
            .unwrap();
            let runner = macos.join("Fixture");
            fs::copy(std::env::current_exe().unwrap(), &runner).unwrap();
            let resource = resources.join("shorebird.yaml");
            fs::write(&resource, b"sealed resource").unwrap();
            fs::write(resources.join("decoy.yaml"), b"sealed resource").unwrap();
            sign_bundle(&root);

            for tampered in [false, true] {
                let mut child = Command::new(&runner);
                child
                    .args([
                        "--exact",
                        "package_identity::macos::tests::static_self_enforces_the_resource_seal",
                    ])
                    .env(CHILD_ROOT, &root)
                    .env_remove(CHILD_TAMPERED);
                if tampered {
                    fs::write(&resource, b"changed resource").unwrap();
                    child.env(CHILD_TAMPERED, "1");
                }
                let output = child.output().unwrap();
                let stdout = String::from_utf8_lossy(&output.stdout);
                assert!(
                    output.status.success() && stdout.contains("1 passed"),
                    "{stdout}\n{}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }

        #[test]
        fn versioned_framework_verifies_sealed_assets() {
            let fixture = tempfile::tempdir().unwrap();
            let root = fixture.path().canonicalize().unwrap().join("Fixture.app");
            let framework = root.join("Contents/Frameworks/App.framework");
            let version = framework.join("Versions/B");
            let resources = version.join("Resources");
            let assets = resources.join("custom_assets");
            fs::create_dir_all(&assets).unwrap();
            symlink("B", framework.join("Versions/Current")).unwrap();
            symlink("Versions/Current/App", framework.join("App")).unwrap();
            symlink("Versions/Current/Resources", framework.join("Resources")).unwrap();
            fs::write(
                resources.join("Info.plist"),
                br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleExecutable</key><string>App</string>
<key>CFBundleIdentifier</key><string>dev.shorebird.framework-resource-fixture</string>
<key>CFBundlePackageType</key><string>FMWK</string>
<key>CFBundleVersion</key><string>1</string>
<key>FLTAssetsPath</key><string>custom_assets</string>
</dict></plist>"#,
            )
            .unwrap();
            let executable = version.join("App");
            fs::copy(std::env::current_exe().unwrap(), &executable).unwrap();
            let yaml_path = assets.join("shorebird.yaml");
            let scope_name = format!(
                "shorebird_release_scope_macos_{}.json",
                crate::config::current_arch()
            );
            fs::write(&yaml_path, b"sealed YAML").unwrap();
            let decoy = assets.join("decoy.yaml");
            fs::write(&decoy, b"sealed YAML").unwrap();
            fs::write(assets.join(&scope_name), b"sealed scope").unwrap();
            sign_bundle(&framework);

            let owner = open_nested_framework(&root, &framework).unwrap();
            let mut locator = MacPolicyResource {
                owner_bundle: framework.clone(),
                selected_executable: executable,
                yaml_path,
            };
            let sealed_assets = selected_sealed_assets_path(&owner, &locator).unwrap();
            assert_eq!(sealed_assets, Path::new("Resources/custom_assets"));
            let sealed_yaml = sealed_assets.join("shorebird.yaml");
            check_resource_bytes(&owner.code, &sealed_yaml, b"sealed YAML").unwrap();
            check_resource_bytes(
                &owner.code,
                &sealed_assets.join(scope_name),
                b"sealed scope",
            )
            .unwrap();
            assert_eq!(
                check_resource_bytes(&owner.code, &sealed_yaml, b"alternate YAML"),
                Err(IntegrityFailure::PackageIdentityMismatch)
            );
            locator.yaml_path = decoy;
            assert_eq!(
                selected_sealed_assets_path(&owner, &locator),
                Err(IntegrityFailure::PackageIdentityMismatch)
            );

            let outside_resources = root.parent().unwrap().join("OutsideResources");
            let outside_assets = outside_resources.join("custom_assets");
            fs::create_dir_all(&outside_assets).unwrap();
            locator.yaml_path = outside_assets.join("shorebird.yaml");
            fs::write(&locator.yaml_path, b"sealed YAML").unwrap();
            let resources_link = framework.join("Resources");
            fs::remove_file(&resources_link).unwrap();
            symlink(outside_resources, resources_link).unwrap();
            assert_eq!(
                selected_sealed_assets_path(&owner, &locator),
                Err(IntegrityFailure::PackageIdentityMismatch)
            );
        }
    }
}

/// Lowercase hex SHA-256 of the DER leaf certificate of the primary
/// Authenticode signer of the PE file at `path` (hardening P6, contract §12).
///
/// The file is opened once, without write or delete sharing, so it cannot be
/// replaced while it is checked. Its DLL file layout and selected sections
/// must match `expected_measurement`. Evidence from mapped memory is limited
/// to the section headers. `WinVerifyTrust` checks the signature of the same
/// open handle, including its file digest and chain to a trusted root, with revocation checking off and
/// no network retrieval, so the check never blocks startup on the network.
/// Only full success is accepted. A signature without an RFC 3161 timestamp
/// stops verifying once its certificate expires, so release signing must
/// timestamp (`signtool sign /tr ... /td sha256`).
#[cfg(target_os = "windows")]
pub fn windows_module_signers(
    path: &std::path::Path,
    expected_measurement: &str,
) -> Result<Vec<String>, String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Security::WinTrust::{
        WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain,
        WTHelperProvDataFromStateData, WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2,
        WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL,
        WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
        WTD_STATEACTION_VERIFY, WTD_UI_NONE,
    };
    const FILE_SHARE_READ: u32 = 0x1;

    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)
        .map_err(|e| format!("cannot open the engine module: {e}"))?;
    let mut image = Vec::new();
    file.read_to_end(&mut image)
        .map_err(|e| format!("cannot read the engine module: {e}"))?;
    let measured = crate::module_measurement::measure_pe_file(&image).map_err(|e| e.to_string())?;
    if measured != expected_measurement {
        return Err("the engine module file differs from the loaded module".into());
    }

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: wide.as_ptr(),
        hFile: file.as_raw_handle() as HANDLE,
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: `data`, `file_info`, `wide` and `file` outlive both calls; the
    // state opened by STATEACTION_VERIFY is closed below on every path, and
    // the provider pointers are read only while it is open.
    unsafe {
        let status = WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut core::ffi::c_void,
        );
        let result = if status != 0 {
            Err(format!(
                "Authenticode verification failed (0x{:08x})",
                status as u32
            ))
        } else {
            let provider = WTHelperProvDataFromStateData(data.hWVTStateData);
            let signer = if provider.is_null() {
                std::ptr::null_mut()
            } else {
                WTHelperGetProvSignerFromChain(provider, 0, 0, 0)
            };
            let certificate = if signer.is_null() {
                std::ptr::null_mut()
            } else {
                WTHelperGetProvCertFromChain(signer, 0)
            };
            if certificate.is_null() || (*certificate).pCert.is_null() {
                Err("Authenticode signature has no signer certificate".into())
            } else {
                let context = &*(*certificate).pCert;
                let der = std::slice::from_raw_parts(
                    context.pbCertEncoded,
                    context.cbCertEncoded as usize,
                );
                Ok(vec![hex::encode(Sha256::digest(der))])
            }
        };
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrust(
            std::ptr::null_mut(),
            &mut action,
            &mut data as *mut WINTRUST_DATA as *mut core::ffi::c_void,
        );
        result
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #[test]
    fn current_signer_binding_is_bounded_and_order_independent() {
        use super::android::{Observation, MAX_SIGNERS};

        let mut observation = Observation::default();
        assert!(observation.signers().is_err());
        assert!(observation.bind(&[[1; 32], [2; 32]]));
        assert!(observation.bind(&[[2; 32], [1; 32], [2; 32]]));
        assert_eq!(
            observation.signers().unwrap(),
            [hex::encode([1; 32]), hex::encode([2; 32])]
        );
        assert!(!observation.bind(&[[1; 32]]));
        assert!(observation.signers().is_err());
        assert!(!observation.bind(&[[1; 32], [2; 32]]));

        let mut observation = Observation::default();
        assert!(!observation.bind(&[[3; 32]; MAX_SIGNERS + 1]));
        assert!(observation.signers().is_err());
        let mut observation = Observation::default();
        assert!(!observation.bind(&[]));
        assert!(observation.signers().is_err());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_adapter_reads_the_running_signature() {
        // On Apple silicon the linker ad-hoc signs cargo's test binaries:
        // valid, but without a team. On Intel it leaves them unsigned, which
        // SecCodeCheckValidity reports as errSecCSUnsigned (-67062). Either
        // way no team is attested, so a manifest naming one rejects them.
        let result = super::macos_running_team_id();
        if cfg!(target_arch = "aarch64") {
            assert_eq!(result, Ok(None));
        } else {
            assert!(
                result == Ok(None)
                    || result == Err(crate::integrity::IntegrityFailure::PackageIdentityMismatch),
                "{result:?}"
            );
        }
    }
}
