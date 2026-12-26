//! Minimal ownership-safe binding to unmodified upstream RandomX v1.
//!
//! VMs stay on their creating thread. Only the single-hash API is exposed: it
//! restores floating-point state, unlike upstream's batched hashing functions.
//! The native source pin and per-file hashes are in `vendor/source.json`.

use std::{ffi::c_void, marker::PhantomData, ptr::NonNull, rc::Rc};

const FLAG_JIT: u32 = 8;
const FLAG_SECURE: u32 = 16;
const FLAG_FULL_MEM: u32 = 4;
const FLAG_LARGE_PAGES: u32 = 1;
const MAX_KEY_BYTES: usize = 60;

extern "C" {
    fn randomx_get_flags() -> u32;
    fn randomx_alloc_cache(flags: u32) -> *mut c_void;
    fn randomx_init_cache(cache: *mut c_void, key: *const c_void, key_size: usize);
    fn randomx_release_cache(cache: *mut c_void);
    fn randomx_create_vm(flags: u32, cache: *mut c_void, dataset: *mut c_void) -> *mut c_void;
    fn randomx_destroy_vm(vm: *mut c_void);
    fn randomx_calculate_hash(
        vm: *mut c_void,
        input: *const c_void,
        size: usize,
        output: *mut c_void,
    );
    fn randomx_calculate_commitment(
        input: *const c_void,
        size: usize,
        hash: *const c_void,
        output: *mut c_void,
    );
}

/// An execution failure, separate from every possible 32-byte hash output.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    /// This wrapper only accepts the upstream supported bounded key length.
    #[error("RandomX key must contain between 1 and 60 bytes")]
    KeyLength,
    /// Allocation or executable-memory support failed.
    #[error("RandomX could not allocate {0}")]
    Allocation(&'static str),
}

/// Execution strategy; both modes compute the identical v1 hash.
#[derive(Clone, Copy, Debug)]
pub enum Mode {
    /// Use the CPU-detected backend; a failed backend is reported to its caller.
    Recommended,
    /// Portable interpreter for independent known-answer comparisons.
    Interpreter,
}

struct Cache(NonNull<c_void>);

impl Drop for Cache {
    fn drop(&mut self) {
        // SAFETY: this cache was allocated by RandomX, is uniquely owned, and
        // every VM referring to it is destroyed before this destructor runs.
        unsafe { randomx_release_cache(self.0.as_ptr()) };
    }
}

/// One light-mode cache and VM. The marker forbids sending or sharing it across threads.
pub struct LightVm {
    vm: NonNull<c_void>,
    _cache: Cache,
    _thread_bound: PhantomData<Rc<()>>,
}

fn allocated(pointer: *mut c_void, object: &'static str) -> Result<NonNull<c_void>, Error> {
    NonNull::new(pointer).ok_or(Error::Allocation(object))
}

impl LightVm {
    /// Creates a v1 light VM keyed by the exact raw bytes, without huge pages.
    pub fn new(key: &[u8], mode: Mode) -> Result<Self, Error> {
        if key.is_empty() || key.len() > MAX_KEY_BYTES {
            return Err(Error::KeyLength);
        }
        // SAFETY: upstream performs CPU feature detection and takes no pointers.
        let recommended = unsafe { randomx_get_flags() };
        let flags = match mode {
            Mode::Recommended => {
                let base = recommended & !(FLAG_FULL_MEM | FLAG_LARGE_PAGES);
                if base & FLAG_JIT != 0 {
                    base | FLAG_SECURE
                } else {
                    base
                }
            }
            Mode::Interpreter => 0,
        };
        Self::with_flags(key, flags)
    }

    fn with_flags(key: &[u8], flags: u32) -> Result<Self, Error> {
        // SAFETY: documented flag bits only; NULL is checked before use.
        let cache = Cache(allocated(unsafe { randomx_alloc_cache(flags) }, "cache")?);
        // SAFETY: cache is live and uniquely owned; input remains live for the call.
        unsafe { randomx_init_cache(cache.0.as_ptr(), key.as_ptr().cast(), key.len()) };
        // SAFETY: light mode uses this live cache, no dataset; VM NULL is checked.
        // On failure the cache's RAII destructor releases it.
        let vm = allocated(
            unsafe { randomx_create_vm(flags, cache.0.as_ptr(), std::ptr::null_mut()) },
            "virtual machine",
        )?;
        Ok(Self {
            vm,
            _cache: cache,
            _thread_bound: PhantomData,
        })
    }

    /// Hashes exact bytes. A mathematically valid all-zero digest is not an error.
    pub fn hash(&mut self, input: &[u8]) -> [u8; 32] {
        let mut output = [0u8; 32];
        // SAFETY: VM and its cache remain live, mutation is exclusive, input is
        // readable and output has 32 writable bytes derived from a mutable borrow.
        unsafe {
            randomx_calculate_hash(
                self.vm.as_ptr(),
                input.as_ptr().cast(),
                input.len(),
                output.as_mut_ptr().cast(),
            )
        };
        output
    }
}

impl Drop for LightVm {
    fn drop(&mut self) {
        // SAFETY: unique valid VM, destroyed exactly once before its cache.
        unsafe { randomx_destroy_vm(self.vm.as_ptr()) };
    }
}

/// Upstream's BLAKE2b-256(input || raw_hash) commitment, useful for interoperability tests.
pub fn commitment(input: &[u8], hash: &[u8; 32]) -> [u8; 32] {
    let mut output = [0u8; 32];
    // SAFETY: all pointers reference live buffers of the documented sizes; output
    // is derived from a mutable borrow and is disjoint from the inputs.
    unsafe {
        randomx_calculate_commitment(
            input.as_ptr().cast(),
            input.len(),
            hash.as_ptr().cast(),
            output.as_mut_ptr().cast(),
        )
    };
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    // Upstream src/tests/tests.cpp, test_a, original algorithm. No trailing NUL is hashed.
    const EXPECTED: &str = "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f";

    #[test]
    fn upstream_v1_known_answer_recommended() {
        let mut vm = LightVm::new(b"test key 000", Mode::Recommended).expect("test VM allocation");
        assert_eq!(hex::encode(vm.hash(b"This is a test")), EXPECTED);
    }

    #[test]
    fn upstream_v1_known_answer_interpreter() {
        let mut vm = LightVm::new(b"test key 000", Mode::Interpreter).expect("test VM allocation");
        assert_eq!(hex::encode(vm.hash(b"This is a test")), EXPECTED);
    }

    #[test]
    fn null_allocations_are_errors() {
        assert_eq!(
            allocated(std::ptr::null_mut(), "virtual machine"),
            Err(Error::Allocation("virtual machine"))
        );
        assert!(matches!(
            LightVm::new(&[0u8; 61], Mode::Interpreter),
            Err(Error::KeyLength)
        ));
    }
}
