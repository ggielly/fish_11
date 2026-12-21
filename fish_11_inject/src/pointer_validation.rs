use windows::Win32::Foundation::{FARPROC, HMODULE};
use windows::Win32::System::ProcessStatus::{GetModuleInformation, MODULEINFO};
use windows::Win32::System::Threading::GetCurrentProcess;

use crate::error::{HookError, HookResult};

/// Validate a function pointer
///
/// Checks:
/// 1. Is not NULL
/// 2. Is within the address space of the given module (if module handle provided)
///
/// # Safety
/// When `module` is provided, it must be a valid handle to a loaded module and
/// `ptr` must have been resolved from that module's export table.
///
/// Note: Address-range validation is sufficient here because the pointers being validated
/// are resolved from the module's export table via `GetProcAddress`. A pointer that falls
/// within the module's address range was either exported by that module or points to data
/// within it : both are valid targets for hooking. We cannot meaningfully verify that the
/// pointer points to executable code without disassembling the instruction stream, which
/// would add complexity without security benefit in this context (the functions are loaded
/// from known, trusted OpenSSL libraries).
pub unsafe fn validate_function_pointer(
    ptr: FARPROC,
    module: Option<HMODULE>,
) -> HookResult<()> {
    if ptr.is_none() {
        return Err(HookError::Missing("function pointer"));
    }

    if let Some(h_module) = module {
        let mut mod_info = MODULEINFO::default();
        let result = GetModuleInformation(
            GetCurrentProcess(),
            h_module,
            &mut mod_info,
            std::mem::size_of::<MODULEINFO>() as u32,
        );

        if result.is_err() {
            return Err(HookError::ModuleInfo);
        }

        let base_addr = mod_info.lpBaseOfDll as usize;
        let end_addr = base_addr + mod_info.SizeOfImage as usize;

        // SAFETY: ptr is guaranteed non-null by the is_none() check above.
        let func_addr: usize = ptr.unwrap() as usize;

        if func_addr < base_addr || func_addr >= end_addr {
            return Err(HookError::InvalidPointer {
                address: func_addr,
                base: base_addr,
                end: end_addr,
            });
        }
    }

    Ok(())
}

/// Transmute a validated `FARPROC` into a concrete function type `T`.
///
/// The caller must provide the concrete type `T` at the call site.
/// The actual ABI/signature correctness is the caller's responsibility :
/// this function only guarantees non-null and in-module-range.
///
/// # Safety
/// Caller must ensure:
/// - `T` is a function pointer type whose ABI and signature match the symbol
/// - `module` matches the DLL where the function resides
pub unsafe fn unsafe_transmute_validated<T: Copy>(
    ptr: FARPROC,
    module: Option<HMODULE>,
) -> HookResult<T> {
    // 1. Validate the pointer
    validate_function_pointer(ptr, module)?;

    // 2. Transmute : the caller chose T, so we trust it matches the symbol.
    //    FARPROC is repr(Option<fn()>); unwrap is safe because validate
    //    already rejected None.
    //    `transmute_copy` is required here because `T` is generic and `transmute`
    //    cannot be used with unsized or generic types. `T: Copy` ensures the
    //    source (fn pointer, pointer-sized) can be safely bit-copied into T.
    let raw = ptr.unwrap();
    let func: T = std::mem::transmute_copy(&raw);
    Ok(func)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_null_function_pointer() {
        // SAFETY: no module range is requested, so only the null check runs.
        let result = unsafe { validate_function_pointer(None, None) };
        assert!(result.is_err());
    }
}
