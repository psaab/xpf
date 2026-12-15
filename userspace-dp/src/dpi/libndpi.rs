//! Pluggable DPI backend seam with optional `--features libndpi` runtime `dlopen`
//! loader (#19583, #19812).
//!
//! Default builds compile ONLY [`PureRustBackend`] with zero `unsafe`, zero
//! `dlopen`, and ZERO extra `DT_NEEDED` shared library dependencies
//! (`make check-userspace-dt-needed`).
//!
//! Enabling `--features libndpi` activates [`LibNdpiBackend`] + [`LibNdpiDynamicLib`],
//! which dynamically loads libnDPI 5.x (`libndpi.so.5` / `libndpi.so`, verifying
//! `ndpi_revision()` major == 5 before calling any init ABI) via
//! `libc::dlopen`/`libc::dlsym` at runtime (keeping `DT_NEEDED` clean even when
//! the feature is enabled!) and falls back gracefully to [`PureRustBackend`] when
//! no compatible system `libndpi` 5.x shared library is installed.

use super::{DissectResult, inspect_l4_payload};

/// Per-worker L7 packet inspection backend trait (strictly thread-local; not `Sync`).
pub(crate) trait DpiBackend {
    fn backend_name(&self) -> &'static str;
    fn inspect_packet(
        &mut self,
        ip_proto: u8,
        src_port: u16,
        dst_port: u16,
        l4_payload: &[u8],
    ) -> DissectResult;
}

/// Default pure-Rust zero-alloc L7 signature backend.
#[derive(Default)]
pub(crate) struct PureRustBackend;

impl DpiBackend for PureRustBackend {
    fn backend_name(&self) -> &'static str {
        "pure-rust-l7"
    }

    #[inline]
    fn inspect_packet(
        &mut self,
        ip_proto: u8,
        src_port: u16,
        dst_port: u16,
        l4_payload: &[u8],
    ) -> DissectResult {
        inspect_l4_payload(ip_proto, src_port, dst_port, l4_payload)
    }
}

/// Active backend name reported in `ProcessStatus` / CLI telemetry.
/// Reports `"libndpi-5.0+pure-rust-l7"` ONLY when libnDPI 5.x was actually
/// loaded and finalized at runtime; otherwise reports `"pure-rust-l7"` honestly.
pub(crate) fn active_backend_name() -> &'static str {
    #[cfg(feature = "libndpi")]
    {
        if dynamic_loader::is_runtime_libndpi_loaded() {
            return "libndpi-5.0+pure-rust-l7";
        }
    }
    "pure-rust-l7"
}

#[cfg(feature = "libndpi")]
mod dynamic_loader {
    use super::*;
    use std::ffi::{CStr, CString, c_char, c_int, c_void};
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};

    /// Default candidate SONAMEs probed when loading libnDPI 5.x dynamically.
    /// Deliberately excludes ABI-incompatible `libndpi.so.4`.
    pub(crate) const DEFAULT_LIBNDPI_CANDIDATES: &[&str] = &["libndpi.so.5", "libndpi.so"];

    /// Process-wide init lock serializing non-reentrant `ndpi_init_detection_module`
    /// calls across workers.
    static INIT_LOCK: Mutex<()> = Mutex::new(());

    /// Reflects whether a native libnDPI 5.x module has been loaded and finalized
    /// at runtime so `active_backend_name()` never misreports fallback builds.
    static NATIVE_LIBNDPI_LOADED: AtomicBool = AtomicBool::new(false);

    pub(super) fn is_runtime_libndpi_loaded() -> bool {
        NATIVE_LIBNDPI_LOADED.load(Ordering::Relaxed)
    }

    // Exact libnDPI 5.0 C ABI signatures:
    //   struct ndpi_detection_module_struct *ndpi_init_detection_module(struct ndpi_global_context *g_ctx, int flags);
    //   void ndpi_exit_detection_module(struct ndpi_detection_module_struct *ndpi_struct);
    //   int ndpi_finalize_initialization(struct ndpi_detection_module_struct *ndpi_str);
    //   int ndpi_load_protocols_file(struct ndpi_detection_module_struct *ndpi_mod, const char *path);
    //   char *ndpi_revision(void);
    type FnInitDetectionModule = unsafe extern "C" fn(*mut c_void, c_int) -> *mut c_void;
    type FnExitDetectionModule = unsafe extern "C" fn(*mut c_void);
    type FnFinalizeInit = unsafe extern "C" fn(*mut c_void) -> c_int;
    type FnLoadProtocolsFile = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
    type FnRevision = unsafe extern "C" fn() -> *const c_char;

    /// Dynamically loaded `libndpi` 5.x shared library handle and resolved symbols.
    /// Owns the `dlopen` handle and calls `dlclose` only once every [`NdpiModule`]
    /// holding an `Arc<LibNdpiDynamicLib>` has been dropped.
    pub(crate) struct LibNdpiDynamicLib {
        handle: *mut c_void,
        loaded_soname: String,
        revision: String,
        init_detection_module: FnInitDetectionModule,
        exit_detection_module: FnExitDetectionModule,
        finalize_initialization: FnFinalizeInit,
        load_protocols_file: Option<FnLoadProtocolsFile>,
    }

    // SAFETY: `LibNdpiDynamicLib` holds immutable function pointers and a process-wide
    // `dlopen` handle whose `dlclose` runs only when the final `Arc` reference drops.
    unsafe impl Send for LibNdpiDynamicLib {}
    unsafe impl Sync for LibNdpiDynamicLib {}

    /// RAII wrapper around a live `ndpi_detection_module_struct *`.
    /// Holds `Arc<LibNdpiDynamicLib>` so `dlclose` can never execute while this
    /// module handle is still alive. Strictly `!Send`/`!Sync` (thread-local).
    pub(crate) struct NdpiModule {
        raw: *mut c_void,
        lib: Arc<LibNdpiDynamicLib>,
        finalized: bool,
    }

    impl NdpiModule {
        /// Load custom rules from `path` into an UNFINALIZED libnDPI 5.x module.
        /// Fails closed if the module has already been finalized.
        pub(crate) fn load_protocols_file(&mut self, path: &Path) -> Result<(), String> {
            if self.finalized {
                return Err(
                    "ndpi_load_protocols_file must be called before ndpi_finalize_initialization"
                        .to_string(),
                );
            }
            let Some(load_fn) = self.lib.load_protocols_file else {
                return Err("ndpi_load_protocols_file symbol unavailable".to_string());
            };
            let path_str = path
                .to_str()
                .ok_or_else(|| "protocols-file path is not valid UTF-8".to_string())?;
            let c_path = CString::new(path_str)
                .map_err(|_| "protocols-file path contains interior NUL".to_string())?;
            // SAFETY: `self.raw` is a live unfinalized libnDPI 5.x module owned by `self`,
            // `self.lib` keeps the DSO mapped, and `c_path` is a valid NUL-terminated string.
            let rc = unsafe { load_fn(self.raw, c_path.as_ptr()) };
            if rc != 0 {
                return Err(format!("ndpi_load_protocols_file returned {rc}"));
            }
            Ok(())
        }

        /// Finalize the libnDPI 5.x detection module after all optional protocol
        /// files have been loaded.
        pub(crate) fn finalize(&mut self) -> Result<(), String> {
            if self.finalized {
                return Ok(());
            }
            // SAFETY: `self.raw` is a live unfinalized libnDPI 5.x module owned by `self`
            // and `self.lib` keeps the DSO mapped.
            let rc = unsafe { (self.lib.finalize_initialization)(self.raw) };
            if rc != 0 {
                return Err(format!("ndpi_finalize_initialization returned {rc}"));
            }
            self.finalized = true;
            NATIVE_LIBNDPI_LOADED.store(true, Ordering::Relaxed);
            Ok(())
        }

        pub(crate) fn is_finalized(&self) -> bool {
            self.finalized
        }

        pub(crate) fn lib(&self) -> &LibNdpiDynamicLib {
            &self.lib
        }
    }

    impl Drop for NdpiModule {
        fn drop(&mut self) {
            if !self.raw.is_null() {
                // SAFETY: `self.raw` was returned by `ndpi_init_detection_module` from
                // `self.lib`, which remains mapped until after `Drop::drop` finishes.
                unsafe {
                    (self.lib.exit_detection_module)(self.raw);
                }
                self.raw = std::ptr::null_mut();
            }
        }
    }

    impl LibNdpiDynamicLib {
        /// Probe the default SONAME candidates (`libndpi.so.5`, `libndpi.so`).
        pub(crate) fn open_default() -> Result<Arc<Self>, String> {
            Self::open_from_paths(DEFAULT_LIBNDPI_CANDIDATES)
        }

        /// Probe an ordered list of shared library SONAMEs or absolute paths via `dlopen`.
        /// Verifies `ndpi_revision()` reports major version `5` before accepting the DSO.
        pub(crate) fn open_from_paths(candidates: &[&str]) -> Result<Arc<Self>, String> {
            let mut last_err = String::from("no candidate paths provided");
            for &candidate in candidates {
                let Ok(c_path) = CString::new(candidate) else {
                    last_err = format!("invalid candidate path {candidate:?}");
                    continue;
                };
                // SAFETY: `c_path` is a valid NUL-terminated C string; RTLD_LAZY | RTLD_LOCAL
                // loads the optional shared library without polluting global symbol resolution.
                let handle =
                    unsafe { libc::dlopen(c_path.as_ptr(), libc::RTLD_LAZY | libc::RTLD_LOCAL) };
                if handle.is_null() {
                    last_err = format!("dlopen({candidate:?}) returned null");
                    continue;
                }
                match Self::resolve_symbols(handle, candidate) {
                    Ok(lib) => return Ok(Arc::new(lib)),
                    Err(err) => {
                        // SAFETY: `handle` is non-null and owned exclusively here on failure.
                        unsafe {
                            libc::dlclose(handle);
                        }
                        last_err = err;
                    }
                }
            }
            Err(last_err)
        }

        fn resolve_symbols(handle: *mut c_void, soname: &str) -> Result<Self, String> {
            // Gate ABI compatibility via `ndpi_revision()` BEFORE calling any init symbol.
            let rev_ptr = resolve_raw_symbol(handle, c"ndpi_revision")
                .ok_or_else(|| format!("{soname}: missing symbol ndpi_revision"))?;
            // SAFETY: `ndpi_revision` takes no arguments and returns a static NUL-terminated
            // version string across libnDPI releases.
            let rev_fn: FnRevision = unsafe { std::mem::transmute(rev_ptr) };
            let s_ptr = unsafe { rev_fn() };
            let revision = if s_ptr.is_null() {
                String::new()
            } else {
                unsafe { CStr::from_ptr(s_ptr) }
                    .to_string_lossy()
                    .into_owned()
            };
            if !is_libndpi_v5_revision(&revision) {
                return Err(format!(
                    "{soname}: incompatible libndpi revision {revision:?} (expected 5.x)"
                ));
            }

            let init_ptr = resolve_raw_symbol(handle, c"ndpi_init_detection_module")
                .ok_or_else(|| format!("{soname}: missing symbol ndpi_init_detection_module"))?;
            let exit_ptr = resolve_raw_symbol(handle, c"ndpi_exit_detection_module")
                .ok_or_else(|| format!("{soname}: missing symbol ndpi_exit_detection_module"))?;
            let finalize_ptr = resolve_raw_symbol(handle, c"ndpi_finalize_initialization")
                .ok_or_else(|| format!("{soname}: missing symbol ndpi_finalize_initialization"))?;
            let load_proto_ptr = resolve_raw_symbol(handle, c"ndpi_load_protocols_file");

            // SAFETY: `revision` was verified as libnDPI 5.x above, matching the exact
            // libnDPI 5.0 2-argument `ndpi_init_detection_module` C ABI signatures.
            let init_detection_module: FnInitDetectionModule =
                unsafe { std::mem::transmute(init_ptr) };
            let exit_detection_module: FnExitDetectionModule =
                unsafe { std::mem::transmute(exit_ptr) };
            let finalize_initialization: FnFinalizeInit =
                unsafe { std::mem::transmute(finalize_ptr) };
            let load_protocols_file: Option<FnLoadProtocolsFile> =
                load_proto_ptr.map(|p| unsafe { std::mem::transmute(p) });

            Ok(Self {
                handle,
                loaded_soname: soname.to_string(),
                revision,
                init_detection_module,
                exit_detection_module,
                finalize_initialization,
                load_protocols_file,
            })
        }

        pub(crate) fn loaded_soname(&self) -> &str {
            &self.loaded_soname
        }

        pub(crate) fn revision(&self) -> &str {
            &self.revision
        }

        /// Allocate an UNFINALIZED thread-local libnDPI 5.x detection module wrapped
        /// in RAII [`NdpiModule`]. Callers may load protocol files before calling
        /// [`NdpiModule::finalize`].
        pub(crate) fn create_module_unfinalized(self: &Arc<Self>) -> Option<NdpiModule> {
            let _guard = INIT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            // SAFETY: serialized via `INIT_LOCK`; passes `(NULL, 0)` matching libnDPI 5.0's
            // 2-argument `ndpi_init_detection_module(NULL, 0)` ABI.
            let raw = unsafe { (self.init_detection_module)(std::ptr::null_mut(), 0) };
            if raw.is_null() {
                return None;
            }
            Some(NdpiModule {
                raw,
                lib: Arc::clone(self),
                finalized: false,
            })
        }
    }

    impl Drop for LibNdpiDynamicLib {
        fn drop(&mut self) {
            if !self.handle.is_null() {
                // SAFETY: `self.handle` was returned by `dlopen` and every `NdpiModule`
                // holding an `Arc<LibNdpiDynamicLib>` has already been dropped.
                unsafe {
                    libc::dlclose(self.handle);
                }
                self.handle = std::ptr::null_mut();
            }
        }
    }

    pub(crate) fn is_libndpi_v5_revision(rev: &str) -> bool {
        rev.trim().starts_with("5.")
    }

    fn resolve_raw_symbol(handle: *mut c_void, name: &CStr) -> Option<*mut c_void> {
        // SAFETY: `handle` is an active `dlopen` handle and `name` is a valid `&CStr`.
        let ptr = unsafe { libc::dlsym(handle, name.as_ptr()) };
        if ptr.is_null() { None } else { Some(ptr) }
    }

    /// Optional libnDPI 5.0 runtime-loaded backend (`--features libndpi`).
    ///
    /// Attempts dynamic `dlopen` of `libndpi.so.5` / `libndpi.so` (verifying
    /// major version 5) and falls back cleanly to [`PureRustBackend`] whenever
    /// libnDPI 5.x is not installed on the host, keeping `DT_NEEDED` 100% clean.
    pub(crate) struct LibNdpiBackend {
        fallback: PureRustBackend,
        hook: Option<fn(u8, u16, u16, &[u8]) -> Option<DissectResult>>,
        module: Option<NdpiModule>,
    }

    impl LibNdpiBackend {
        pub(crate) fn new(hook: Option<fn(u8, u16, u16, &[u8]) -> Option<DissectResult>>) -> Self {
            Self {
                fallback: PureRustBackend,
                hook,
                module: None,
            }
        }

        /// Attempt to dynamically load `libndpi.so.5` / `libndpi.so` and finalize it.
        /// Always succeeds: if the shared library is absent or incompatible, operates
        /// seamlessly in pure-Rust fallback mode (`is_native_loaded() == false`).
        pub(crate) fn try_load_default() -> Self {
            Self::try_load_from_paths_with_protocols(DEFAULT_LIBNDPI_CANDIDATES, None)
        }

        /// Attempt to dynamically load libnDPI 5.x from custom candidate paths,
        /// gracefully falling back to [`PureRustBackend`] if unavailable.
        pub(crate) fn try_load_from_paths(candidates: &[&str]) -> Self {
            Self::try_load_from_paths_with_protocols(candidates, None)
        }

        /// Load libnDPI 5.x, optionally install `protocols_file` strictly BEFORE
        /// calling `ndpi_finalize_initialization`, and fall back to [`PureRustBackend`]
        /// on any error.
        pub(crate) fn try_load_from_paths_with_protocols(
            candidates: &[&str],
            protocols_file: Option<&Path>,
        ) -> Self {
            let Ok(lib) = LibNdpiDynamicLib::open_from_paths(candidates) else {
                return Self::new(None);
            };
            let Some(mut module) = lib.create_module_unfinalized() else {
                return Self::new(None);
            };
            if let Some(path) = protocols_file
                && module.load_protocols_file(path).is_err()
            {
                return Self::new(None);
            }
            if module.finalize().is_err() {
                return Self::new(None);
            }
            Self {
                fallback: PureRustBackend,
                hook: None,
                module: Some(module),
            }
        }

        pub(crate) fn is_native_loaded(&self) -> bool {
            self.module.as_ref().is_some_and(NdpiModule::is_finalized)
        }

        pub(crate) fn loaded_soname(&self) -> Option<&str> {
            self.module.as_ref().map(|m| m.lib().loaded_soname())
        }

        pub(crate) fn revision(&self) -> Option<&str> {
            self.module.as_ref().map(|m| m.lib().revision())
        }
    }

    impl DpiBackend for LibNdpiBackend {
        fn backend_name(&self) -> &'static str {
            if self.is_native_loaded() {
                "libndpi-5.0+pure-rust-l7"
            } else {
                "pure-rust-l7"
            }
        }

        fn inspect_packet(
            &mut self,
            ip_proto: u8,
            src_port: u16,
            dst_port: u16,
            l4_payload: &[u8],
        ) -> DissectResult {
            if let Some(hook) = self.hook {
                if let Some(res) = hook(ip_proto, src_port, dst_port, l4_payload) {
                    return res;
                }
            }
            self.fallback
                .inspect_packet(ip_proto, src_port, dst_port, l4_payload)
        }
    }
}

#[cfg(feature = "libndpi")]
#[allow(unused_imports)]
pub(crate) use dynamic_loader::{
    DEFAULT_LIBNDPI_CANDIDATES, LibNdpiBackend, LibNdpiDynamicLib, NdpiModule,
    is_libndpi_v5_revision,
};
