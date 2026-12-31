//! This module handles the registration and management of external engines for the FiSH IRC client.

use std::collections::HashMap;
use std::ffi::{CStr, CString};

use fish_11_core::globals::FISH_INJECT_ENGINE_VERSION;
#[cfg(debug_assertions)]
use log::trace;
use log::{error, info, warn};
use parking_lot::{Mutex, RwLock};

// C structure definition provided by engines.
//
// Callback fields are `Option<fn>` so a NULL supplied by a C engine can be
// detected safely: `Option<extern "C" fn>` has the same layout as the bare
// function pointer (NULL niche), so the C side keeps using plain pointers.
#[repr(C)]
pub struct FishInjectEngine {
    pub version: u32,
    pub engine_name: *const i8,
    // True if engine should run *after* others callback for outgoing IRC lines (before encryption/sending)
    pub is_postprocessor: bool,

    // Args: socket_id (u32), line (*const i8 UTF-8), line_len (usize)
    // Returns: *mut i8 (new UTF-8 line, must be freed by Inject DLL via free_string) or NULL if unchanged
    pub on_outgoing_irc_line: Option<unsafe extern "C" fn(u32, *const i8, usize) -> *mut i8>,

    // Callback for incoming IRC lines (after receiving/decryption)
    // Args: socket_id (u32), line (*const i8 UTF-8), line_len (usize)
    // Returns: *mut i8 (new UTF-8 line, must be freed via free_string) or NULL if unchanged
    pub on_incoming_irc_line: Option<unsafe extern "C" fn(u32, *const i8, usize) -> *mut i8>,

    // Callback when a socket connection is closed
    // Args: socket_id (u32)
    pub on_socket_closed: Option<unsafe extern "C" fn(u32)>,

    // Callback for the Inject DLL to free strings returned by the engine
    // Args: string_ptr (*mut i8)
    pub free_string: Option<unsafe extern "C" fn(*mut i8)>,

    // Callback for the Inject DLL to get the network name for a socket
    // Args: socket_id (u32)
    // Returns: *mut i8 (new UTF-8 string, must be freed via free_string) or NULL if not found
    pub get_network_name: Option<unsafe extern "C" fn(u32) -> *mut i8>,
}

// Rust wrapper for safe handling of engine callbacks and data
#[derive(Clone)]
pub struct SafeEngine {
    engine_addr: usize,
    pub version: u32,
    pub engine_name: String,
    pub is_postprocessor: bool,

    // Store function pointers directly
    on_outgoing_irc_line_ptr: unsafe extern "C" fn(u32, *const i8, usize) -> *mut i8,
    on_incoming_irc_line_ptr: unsafe extern "C" fn(u32, *const i8, usize) -> *mut i8,
    on_socket_closed_ptr: unsafe extern "C" fn(u32),
    free_string_ptr: unsafe extern "C" fn(*mut i8),
    get_network_name_ptr: unsafe extern "C" fn(u32) -> *mut i8,
}

// SAFETY: SafeEngine stores raw function pointers from external DLLs (engines).
// These pointers are valid as long as the engine DLL is loaded, which is guaranteed
// by the engine lifecycle management in InjectEngines. The engine DLLs are loaded
// via LoadLibraryA and unloaded via FreeLibrary only when all references are dropped.
// All callback invocations go through SafeEngine wrappers that validate pointers
// before calling. The engine registration API requires engines to provide valid
// function pointers at registration time, and version compatibility is verified.
unsafe impl Send for SafeEngine {}
unsafe impl Sync for SafeEngine {}

impl SafeEngine {
    // Unsafe because it dereferences the raw pointer
    pub unsafe fn new(engine: *const FishInjectEngine) -> Option<Self> {
        if engine.is_null() {
            return None;
        }
        let engine_ref = &*engine;

        // Check version compatibility
        if engine_ref.version != FISH_INJECT_ENGINE_VERSION {
            error!(
                "Engine version mismatch: expected {}, got {}",
                FISH_INJECT_ENGINE_VERSION, engine_ref.version
            );
            return None;
        }

        // Safely get engine name
        let name = if engine_ref.engine_name.is_null() {
            warn!("Engine registered with NULL name.");
            "<Unnamed Engine>".to_string()
        } else {
            CStr::from_ptr(engine_ref.engine_name).to_string_lossy().into_owned()
        };

        // Every callback is mandatory: invoking a NULL pointer would crash
        // mIRC. Reject the engine instead of registering a broken one.
        let (
            Some(on_outgoing_irc_line),
            Some(on_incoming_irc_line),
            Some(on_socket_closed),
            Some(free_string),
            Some(get_network_name),
        ) = (
            engine_ref.on_outgoing_irc_line,
            engine_ref.on_incoming_irc_line,
            engine_ref.on_socket_closed,
            engine_ref.free_string,
            engine_ref.get_network_name,
        )
        else {
            error!("Engine '{}' registered with NULL callback(s); rejecting.", name);
            return None;
        };

        Some(SafeEngine {
            engine_addr: engine as usize,
            version: engine_ref.version,
            engine_name: name,
            is_postprocessor: engine_ref.is_postprocessor,
            on_outgoing_irc_line_ptr: on_outgoing_irc_line,
            on_incoming_irc_line_ptr: on_incoming_irc_line,
            on_socket_closed_ptr: on_socket_closed,
            free_string_ptr: free_string,
            get_network_name_ptr: get_network_name,
        })
    }

    /// Wrapper for outgoing line processing
    pub fn on_outgoing_irc_line(&self, socket: u32, line: &mut String) -> bool {
        let c_line = match CString::new(line.clone()) {
            // Clone line data for C call
            Ok(s) => s,
            Err(e) => {
                error!(
                    "Engine '{}': failed to convert outgoing line to CString: {}",
                    self.engine_name, e
                );
                return false; // Cannot call engine
            }
        };

        let returned_ptr = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            (self.on_outgoing_irc_line_ptr)(socket, c_line.as_ptr(), line.len())
        })) {
            Ok(ptr) => ptr,
            Err(_) => {
                error!("Engine '{}' panicked in on_outgoing_irc_line()", self.engine_name);
                let mut c_line_bytes = c_line.into_bytes_with_nul();
                crate::zeroize_utils::zeroize_vec(&mut c_line_bytes);
                return false;
            }
        };

        // Wipe the plaintext copy handed to the engine.
        let mut c_line_bytes = c_line.into_bytes_with_nul();
        crate::zeroize_utils::zeroize_vec(&mut c_line_bytes);

        if !returned_ptr.is_null() {
            // Engine returned a modified string
            let modified_c_str = unsafe { CStr::from_ptr(returned_ptr) };
            let modified_string = modified_c_str.to_string_lossy().into_owned();

            unsafe {
                (self.free_string_ptr)(returned_ptr); // Free the string returned by the engine
            }

            // Replace original line content, wiping the old plaintext first.
            crate::zeroize_utils::zeroize_string(line);
            *line = modified_string;

            true // Indicate modification
        } else {
            false // No modification
        }
    }

    /// Wrapper for incoming line processing
    pub fn on_incoming_irc_line(&self, socket: u32, line: &mut String) -> bool {
        let c_line = match CString::new(line.clone()) {
            Ok(s) => s,
            Err(e) => {
                error!(
                    "Engine '{}': failed to convert incoming line to CString: {}",
                    self.engine_name, e
                );
                return false;
            }
        };

        let returned_ptr = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe {
            (self.on_incoming_irc_line_ptr)(socket, c_line.as_ptr(), line.len())
        })) {
            Ok(ptr) => ptr,
            Err(_) => {
                error!("Engine '{}' panicked in on_incoming_irc_line()", self.engine_name);
                let mut c_line_bytes = c_line.into_bytes_with_nul();
                crate::zeroize_utils::zeroize_vec(&mut c_line_bytes);
                return false;
            }
        };

        // Wipe the plaintext/ciphertext copy handed to the engine.
        let mut c_line_bytes = c_line.into_bytes_with_nul();
        crate::zeroize_utils::zeroize_vec(&mut c_line_bytes);

        if !returned_ptr.is_null() {
            let modified_c_str = unsafe { CStr::from_ptr(returned_ptr) };
            let modified_string = modified_c_str.to_string_lossy().into_owned();

            unsafe {
                (self.free_string_ptr)(returned_ptr);
            }
            crate::zeroize_utils::zeroize_string(line);
            *line = modified_string;
            true
        } else {
            false
        }
    }

    pub fn on_socket_closed(&self, socket: u32) {
        let result = std::panic::catch_unwind(|| {
            unsafe { (self.on_socket_closed_ptr)(socket) };
        });

        if let Err(e) = result {
            error!("Engine '{}' panicked in on_socket_closed() : {:?}", self.engine_name, e);
        }
    }

    /// Wrapper for getting network name
    pub fn get_network_name(&self, socket: u32) -> Option<String> {
        let returned_ptr = unsafe { (self.get_network_name_ptr)(socket) };

        if !returned_ptr.is_null() {
            let c_str = unsafe { CStr::from_ptr(returned_ptr) };
            let network_name = c_str.to_string_lossy().into_owned();

            unsafe {
                (self.free_string_ptr)(returned_ptr);
            }

            Some(network_name)
        } else {
            None
        }
    }
}

/// Manages the collection of registered engines
pub struct InjectEngines {
    // Use RwLock for concurrent reads, occasional writes (register/unregister)
    // Separate lists for pre-processors and post-processors
    pre_engines: RwLock<Vec<SafeEngine>>,
    post_engines: RwLock<Vec<SafeEngine>>,

    // Store pointer addresses (usize) to check for duplicates during registration/unregistration
    // This is Send + Sync safe.
    registered_ptrs: Mutex<HashMap<usize, String>>,
}

impl InjectEngines {
    pub fn new() -> Self {
        InjectEngines {
            pre_engines: RwLock::new(Vec::new()),
            post_engines: RwLock::new(Vec::new()),
            registered_ptrs: Mutex::new(HashMap::new()),
        }
    }

    /// Helper to get all engines (pre and post) in a safe way.
    ///
    /// Callers must not invoke callbacks from the returned clone outside the
    /// engine read lock: unregister/unload relies on the read lock to wait for
    /// in-flight callbacks. Prefer `on_outgoing_irc_line` / `on_incoming_irc_line`.
    pub fn get_engines(&self) -> Vec<SafeEngine> {
        let pre = self.pre_engines.read();
        let post = self.post_engines.read();
        pre.iter().cloned().chain(post.iter().cloned()).collect()
    }

    pub fn has_engines(&self) -> bool {
        !self.pre_engines.read().is_empty() || !self.post_engines.read().is_empty()
    }

    /// Register an engine from the C API pointer
    pub fn register(&self, engine_ptr: *const FishInjectEngine) -> bool {
        if engine_ptr.is_null() {
            error!("Attempted to register a NULL engine pointer.");
            return false;
        }
        // Use pointer address as the key (thread-safe)
        let engine_addr = engine_ptr as usize;

        // Create the safe wrapper (unsafe block)
        let safe_engine = match unsafe { SafeEngine::new(engine_ptr) } {
            Some(se) => se,
            None => {
                error!(
                    "Failed to create SafeEngine wrapper (null, version mismatch, or bad name)."
                );
                return false;
            }
        };

        // Lock pointers map first to check for duplicates and insert
        let mut ptrs = self.registered_ptrs.lock();

        if ptrs.contains_key(&engine_addr) {
            warn!(
                "Engine '{}' (addr={}) already registered.",
                safe_engine.engine_name, engine_addr
            );
            return false; // Already registered
        }
        ptrs.insert(engine_addr, safe_engine.engine_name.clone());

        // Add to the appropriate engine list based on postprocessor flag
        if safe_engine.is_postprocessor {
            let mut post = self.post_engines.write();

            #[cfg(debug_assertions)]
            info!("Registering POST-processor engine: {}", safe_engine.engine_name);

            post.push(safe_engine);
        } else {
            let mut pre = self.pre_engines.write();

            #[cfg(debug_assertions)]
            info!("Registering PRE-processor engine: {}", safe_engine.engine_name);

            pre.push(safe_engine);
        }

        drop(ptrs);

        true // Success
    }

    /// Unregister an engine using the C API pointer
    pub fn unregister(&self, engine_ptr: *const FishInjectEngine) -> bool {
        if engine_ptr.is_null() {
            error!("Attempted to unregister a NULL engine pointer.");
            return false;
        }
        let engine_addr = engine_ptr as usize;

        // Lock pointers map to check existence and remove
        let mut ptrs = self.registered_ptrs.lock();

        let engine_name = match ptrs.get(&engine_addr).cloned() {
            Some(name) => name,
            None => {
                warn!(
                    "Attempted to unregister an engine pointer ({:?}) that was not registered.",
                    engine_ptr
                );
                return false; // Not found
            }
        };
        info!("Unregistering engine: {}", engine_name);

        let pre_len_before = self.pre_engines.read().len();
        let post_len_before = self.post_engines.read().len();

        let pre_len_after = {
            let mut pre = self.pre_engines.write();
            pre.retain(|e| e.engine_addr != engine_addr);
            pre.len()
        };
        let post_len_after = {
            let mut post = self.post_engines.write();
            post.retain(|e| e.engine_addr != engine_addr);
            post.len()
        };
        let removed_count = (pre_len_before - pre_len_after) + (post_len_before - post_len_after);

        ptrs.remove(&engine_addr);
        drop(ptrs);

        if removed_count == 0 {
            warn!(
                "Engine '{}' removed from registered pointers map but not found in pre/post lists.",
                engine_name
            );
            // This might indicate an internal inconsistency
        } else if removed_count > 1 {
            warn!(
                "Engine '{}' removed from multiple lists or multiple times. Check for non-unique names ?",
                engine_name
            );
        }

        removed_count > 0 // Return true if removed from at least one list
    }

    /// Process an outgoing line through all registered engines
    pub fn on_outgoing_irc_line(&self, socket: u32, line: &mut String) -> bool {
        let mut modified = false;

        // Run pre-processors
        let pre = self.pre_engines.read();

        for engine in pre.iter() {
            if engine.on_outgoing_irc_line(socket, line) {
                modified = true;
            }
        }
        drop(pre); // Release read lock

        // Run post-processors
        let post = self.post_engines.read();

        for engine in post.iter() {
            if engine.on_outgoing_irc_line(socket, line) {
                modified = true;
            }
        }
        drop(post); // Release read lock

        modified
    }

    /// Process an incoming line through all registered engines
    pub fn on_incoming_irc_line(&self, socket: u32, line: &mut String) -> bool {
        let mut modified = false;

        // Run pre-processors
        let pre = self.pre_engines.read();

        for engine in pre.iter() {
            if engine.on_incoming_irc_line(socket, line) {
                modified = true;
            }
        }
        drop(pre);

        // Run post-processors
        let post = self.post_engines.read();

        for engine in post.iter() {
            if engine.on_incoming_irc_line(socket, line) {
                modified = true;
            }
        }
        drop(post);

        modified
    }

    /// Notify all engines that a socket has closed
    pub fn on_socket_closed(&self, socket: u32) {
        #[cfg(debug_assertions)]
        trace!("Notifying engines about closure of socket {}", socket);

        let pre = self.pre_engines.read();

        for engine in pre.iter() {
            engine.on_socket_closed(socket);
        }

        drop(pre);

        let post = self.post_engines.read();

        for engine in post.iter() {
            engine.on_socket_closed(socket);
        }
        drop(post);
    }

    /// Get a list of registered engine names
    pub fn get_engine_list(&self) -> String {
        let mut result = String::new();
        let pre = self.pre_engines.read();

        for engine in pre.iter() {
            result.push_str(&format!("[PRE:{}]", engine.engine_name));
        }

        drop(pre);

        let post = self.post_engines.read();

        for engine in post.iter() {
            result.push_str(&format!("[POST:{}]", engine.engine_name));
        }
        drop(post);

        result
    }
}

/// C API for the engine registration
#[no_mangle]
pub extern "C" fn RegisterEngine(engine: *const FishInjectEngine) -> i32 {
    // Use the global ENGINES instance from lib.rs
    use crate::ENGINES;

    let engines_lock = match ENGINES.lock() {
        Ok(guard) => guard,
        Err(e) => {
            error!("RegisterEngine() : failed to lock ENGINES: {}", e);
            // Attempt to recover from poisoned lock
            e.into_inner()
        }
    };

    if let Some(ref engines_ref) = *engines_lock {
        if engines_ref.register(engine) {
            0 // Success
        } else {
            1 // Failed (already registered, version mismatch, etc.)
        }
    } else {
        error!("RegisterEngine() called but ENGINES global is not initialized !");
        -1 // Critical error
    }
}

/// C API for unregistering the engine
#[no_mangle]
pub extern "C" fn UnregisterEngine(engine: *const FishInjectEngine) -> i32 {
    use crate::ENGINES;

    let engines_lock = match ENGINES.lock() {
        Ok(guard) => guard,
        Err(e) => {
            error!("UnregisterEngine() : failed to lock ENGINES: {}", e);
            // Attempt to recover from poisoned lock
            e.into_inner()
        }
    };

    if let Some(ref engines_ref) = *engines_lock {
        if engines_ref.unregister(engine) {
            0 // Success
        } else {
            1 // Failed (not found)
        }
    } else {
        error!("UnregisterEngine() called but ENGINES global is not initialized !");
        -1 // Critical error
    }
}

/// Gets the network name associated with a socket ID.
///
/// # Safety
/// The returned string must be freed by calling FreeString() function
/// to avoid memory leaks. The caller owns the returned string pointer.
#[no_mangle]
pub unsafe extern "C" fn GetNetworkName(socket_id: u32) -> *mut std::ffi::c_char {
    use crate::ACTIVE_SOCKETS;

    if let Some(socket_info) = ACTIVE_SOCKETS.get(&socket_id) {
        let network_name_guard = socket_info.network_name.read();
        if let Some(network_name) = &*network_name_guard {
            if let Ok(c_string) = CString::new(network_name.clone()) {
                return c_string.into_raw();
            }
        }
    }
    std::ptr::null_mut()
}

/// Frees a string allocated by this DLL.
///
/// # Safety
/// This function should only be called with pointers returned by functions
/// in this DLL that explicitly state the returned pointer must be freed
/// using this function.
#[no_mangle]
pub unsafe extern "C" fn FreeString(str_ptr: *mut std::ffi::c_char) {
    if !str_ptr.is_null() {
        // Convert back to CString which will be automatically freed when it goes out of scope
        let _ = std::ffi::CString::from_raw(str_ptr);
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::CString;

    use super::*;

    // Mock function implementations for testing
    unsafe extern "C" fn mock_on_outgoing_irc_line(
        _socket: u32,
        _line: *const i8,
        _len: usize,
    ) -> *mut i8 {
        std::ptr::null_mut()
    }

    unsafe extern "C" fn mock_on_incoming_irc_line(
        _socket: u32,
        _line: *const i8,
        _len: usize,
    ) -> *mut i8 {
        std::ptr::null_mut()
    }

    unsafe extern "C" fn mock_on_socket_closed(_socket: u32) {}

    unsafe extern "C" fn mock_free_string(_ptr: *mut i8) {}

    unsafe extern "C" fn mock_get_network_name(_socket: u32) -> *mut i8 {
        std::ptr::null_mut()
    }

    #[test]
    fn test_safe_engine_creation() {
        let engine_name_cstr = CString::new("TestEngine").unwrap();
        let engine = FishInjectEngine {
            version: FISH_INJECT_ENGINE_VERSION,
            engine_name: engine_name_cstr.as_ptr(),
            is_postprocessor: false,
            on_outgoing_irc_line: Some(mock_on_outgoing_irc_line),
            on_incoming_irc_line: Some(mock_on_incoming_irc_line),
            on_socket_closed: Some(mock_on_socket_closed),
            free_string: Some(mock_free_string),
            get_network_name: Some(mock_get_network_name),
        };

        // Create a SafeEngine from the FishInjectEngine
        let safe_engine = unsafe { SafeEngine::new(&engine) };
        assert!(safe_engine.is_some());

        let safe_engine = safe_engine.unwrap();
        assert_eq!(safe_engine.version, FISH_INJECT_ENGINE_VERSION);
        assert_eq!(safe_engine.engine_name, "TestEngine");
        assert!(!safe_engine.is_postprocessor);
    }

    #[test]
    fn test_safe_engine_version_mismatch() {
        let engine_name_cstr = CString::new("TestEngine").unwrap();
        let engine = FishInjectEngine {
            version: FISH_INJECT_ENGINE_VERSION + 1, // Wrong version
            engine_name: engine_name_cstr.as_ptr(),
            is_postprocessor: false,
            on_outgoing_irc_line: Some(mock_on_outgoing_irc_line),
            on_incoming_irc_line: Some(mock_on_incoming_irc_line),
            on_socket_closed: Some(mock_on_socket_closed),
            free_string: Some(mock_free_string),
            get_network_name: Some(mock_get_network_name),
        };

        // Create a SafeEngine from the FishInjectEngine with wrong version
        let safe_engine = unsafe { SafeEngine::new(&engine) };
        assert!(safe_engine.is_none());
    }

    #[test]
    fn test_safe_engine_rejects_null_callbacks() {
        let engine_name_cstr = CString::new("NullEngine").unwrap();
        let engine = FishInjectEngine {
            version: FISH_INJECT_ENGINE_VERSION,
            engine_name: engine_name_cstr.as_ptr(),
            is_postprocessor: false,
            on_outgoing_irc_line: Some(mock_on_outgoing_irc_line),
            on_incoming_irc_line: Some(mock_on_incoming_irc_line),
            on_socket_closed: Some(mock_on_socket_closed),
            free_string: Some(mock_free_string),
            get_network_name: None, // NULL callback must be rejected
        };

        let safe_engine = unsafe { SafeEngine::new(&engine) };
        assert!(safe_engine.is_none());
    }

    #[test]
    fn test_inject_engines_registration() {
        let engines = InjectEngines::new();

        // Create a mock engine for testing
        let engine_name_cstr = CString::new("TestEngine").unwrap();
        let engine = FishInjectEngine {
            version: FISH_INJECT_ENGINE_VERSION,
            engine_name: engine_name_cstr.as_ptr(),
            is_postprocessor: false,
            on_outgoing_irc_line: Some(mock_on_outgoing_irc_line),
            on_incoming_irc_line: Some(mock_on_incoming_irc_line),
            on_socket_closed: Some(mock_on_socket_closed),
            free_string: Some(mock_free_string),
            get_network_name: Some(mock_get_network_name),
        };

        // Register the engine
        let result = engines.register(&engine);
        assert!(result);

        // Check that the engine list is not empty
        let engine_list = engines.get_engine_list();
        assert!(engine_list.contains("TestEngine"));
    }

    #[test]
    fn test_inject_engines_unregister() {
        let engines = InjectEngines::new();

        // Create the engine with a static lifetime name to keep the CString alive
        let engine_name_cstr = CString::new("UnregisterTestEngine").unwrap();
        let engine = FishInjectEngine {
            version: FISH_INJECT_ENGINE_VERSION,
            engine_name: engine_name_cstr.as_ptr(),
            is_postprocessor: false, // This means it will be in pre_engines list
            on_outgoing_irc_line: Some(mock_on_outgoing_irc_line),
            on_incoming_irc_line: Some(mock_on_incoming_irc_line),
            on_socket_closed: Some(mock_on_socket_closed),
            free_string: Some(mock_free_string),
            get_network_name: Some(mock_get_network_name),
        };

        // Register and then unregister the engine using the same variable
        let register_result = engines.register(&engine);
        assert!(register_result);

        let unregister_result = engines.unregister(&engine);
        assert!(unregister_result);
        assert_eq!(engines.get_engines().len(), 0);
    }

    #[test]
    fn test_inject_engines_new() {
        let engines = InjectEngines::new();

        // Check that new engines instance has empty lists
        assert_eq!(engines.get_engines().len(), 0);
        assert_eq!(engines.get_engine_list(), "");
    }
}
