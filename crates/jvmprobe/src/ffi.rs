//! Minimal hand-written JNI / JVMTI bindings.
//!
//! Function-table indices come from the JDK 21 `jni.h` / `jvmti.h` (the
//! tables are append-only, so the indices are the same on Java 8 to 21 for
//! everything used here). All calls go through the tables with the platform
//! "system" calling convention (`JNICALL`).

#![allow(non_camel_case_types, clippy::missing_safety_doc)]

use std::ffi::{c_char, c_void, CStr};
use std::ptr::null_mut;

pub type jint = i32;
pub type jlong = i64;
pub type jboolean = u8;
pub type jobject = *mut c_void;
pub type jclass = jobject;
pub type jthread = jobject;
pub type jmethodID = *mut c_void;
pub type jfieldID = *mut c_void;

/// `JNIEnv*`, `JavaVM*` and `jvmtiEnv*` are all pointers to a pointer to a
/// function table.
pub type RawIface = *mut *const *const c_void;

pub const JNI_OK: jint = 0;
pub const JNI_EDETACHED: jint = -2;
pub const JNI_VERSION_1_6: jint = 0x0001_0006;
pub const JVMTI_VERSION_1_2: jint = 0x3001_0200;
pub const JVMTI_VERSION_1_1: jint = 0x3001_0100;

pub const JVMTI_CLASS_STATUS_ARRAY: jint = 16;
pub const JVMTI_CLASS_STATUS_PRIMITIVE: jint = 32;

/// Capability bits (`jvmtiCapabilities` bit fields, first field = bit 0).
pub const CAN_TAG_OBJECTS: u32 = 0;
pub const CAN_GET_SOURCE_FILE_NAME: u32 = 11;
pub const CAN_GET_CONSTANT_POOL: u32 = 35;

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Capabilities(pub [u32; 4]);

impl Capabilities {
    pub fn with(mut self, bit: u32) -> Self {
        self.0[(bit / 32) as usize] |= 1 << (bit % 32);
        self
    }
    pub fn has(&self, bit: u32) -> bool {
        self.0[(bit / 32) as usize] & (1 << (bit % 32)) != 0
    }
    pub fn and(self, other: Capabilities) -> Self {
        Capabilities([self.0[0] & other.0[0], self.0[1] & other.0[1], self.0[2] & other.0[2], self.0[3] & other.0[3]])
    }
}

#[repr(C)]
pub struct ThreadInfoRaw {
    pub name: *mut c_char,
    pub priority: jint,
    pub is_daemon: jboolean,
    pub thread_group: jobject,
    pub context_class_loader: jobject,
}

#[repr(C)]
pub struct ThreadGroupInfoRaw {
    pub parent: jobject,
    pub name: *mut c_char,
    pub max_priority: jint,
    pub is_daemon: jboolean,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct FrameInfoRaw {
    pub method: jmethodID,
    pub location: jlong,
}

#[repr(C)]
pub struct StackInfoRaw {
    pub thread: jthread,
    pub state: jint,
    pub frame_buffer: *mut FrameInfoRaw,
    pub frame_count: jint,
}

pub type HeapIterationCallback = unsafe extern "system" fn(jlong, jlong, *mut jlong, jint, *mut c_void) -> jint;

/// `jvmtiHeapCallbacks`: 16 function pointers, only the first one is used.
#[repr(C)]
pub struct HeapCallbacks {
    pub heap_iteration: Option<HeapIterationCallback>,
    pub rest: [usize; 15],
}

#[repr(C)]
pub struct AttachArgs {
    pub version: jint,
    pub name: *const c_char,
    pub group: jobject,
}

#[inline]
unsafe fn slot<T: Copy>(iface: RawIface, idx: usize) -> T {
    let table = *iface;
    let f = *table.add(idx);
    debug_assert!(!f.is_null());
    std::mem::transmute_copy::<*const c_void, T>(&f)
}

/// Modified UTF-8 from the JVM, lossily as a Rust string.
pub unsafe fn cstr(p: *const c_char) -> String {
    if p.is_null() {
        return String::new();
    }
    String::from_utf8_lossy(CStr::from_ptr(p).to_bytes()).into_owned()
}

// ---------------------------------------------------------------------------
// JavaVM (invocation interface)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub struct Vm(pub RawIface);

impl Vm {
    pub unsafe fn get_env(&self, version: jint) -> (jint, RawIface) {
        let f: unsafe extern "system" fn(RawIface, *mut RawIface, jint) -> jint = slot(self.0, 6);
        let mut env: RawIface = null_mut();
        let rc = f(self.0, &mut env, version);
        (rc, env)
    }
    pub unsafe fn attach_daemon(&self, name: &CStr) -> (jint, RawIface) {
        let f: unsafe extern "system" fn(RawIface, *mut RawIface, *mut AttachArgs) -> jint = slot(self.0, 7);
        let mut env: RawIface = null_mut();
        let mut args = AttachArgs { version: JNI_VERSION_1_6, name: name.as_ptr(), group: null_mut() };
        let rc = f(self.0, &mut env, &mut args);
        (rc, env)
    }
    pub unsafe fn detach(&self) -> jint {
        let f: unsafe extern "system" fn(RawIface) -> jint = slot(self.0, 5);
        f(self.0)
    }
}

// ---------------------------------------------------------------------------
// JNIEnv
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub struct Jni(pub RawIface);

impl Jni {
    /// `GetVersion`: the JNI version (`0x00150000` on Java 21).
    pub unsafe fn version(&self) -> jint {
        let f: unsafe extern "system" fn(RawIface) -> jint = slot(self.0, 4);
        f(self.0)
    }
    pub unsafe fn find_class(&self, name: &CStr) -> jclass {
        let f: unsafe extern "system" fn(RawIface, *const c_char) -> jclass = slot(self.0, 6);
        let c = f(self.0, name.as_ptr());
        self.clear();
        c
    }
    /// Clears a pending exception; returns whether there was one.
    pub unsafe fn clear(&self) -> bool {
        let check: unsafe extern "system" fn(RawIface) -> jboolean = slot(self.0, 228);
        if check(self.0) != 0 {
            let clear: unsafe extern "system" fn(RawIface) = slot(self.0, 17);
            clear(self.0);
            true
        } else {
            false
        }
    }
    pub unsafe fn push_frame(&self, capacity: jint) -> bool {
        let f: unsafe extern "system" fn(RawIface, jint) -> jint = slot(self.0, 19);
        let ok = f(self.0, capacity) == JNI_OK;
        self.clear();
        ok
    }
    pub unsafe fn pop_frame(&self) {
        let f: unsafe extern "system" fn(RawIface, jobject) -> jobject = slot(self.0, 20);
        f(self.0, null_mut());
    }
    pub unsafe fn new_global(&self, o: jobject) -> jobject {
        if o.is_null() {
            return o;
        }
        let f: unsafe extern "system" fn(RawIface, jobject) -> jobject = slot(self.0, 21);
        f(self.0, o)
    }
    pub unsafe fn delete_global(&self, o: jobject) {
        if !o.is_null() {
            let f: unsafe extern "system" fn(RawIface, jobject) = slot(self.0, 22);
            f(self.0, o)
        }
    }
    pub unsafe fn delete_local(&self, o: jobject) {
        if !o.is_null() {
            let f: unsafe extern "system" fn(RawIface, jobject) = slot(self.0, 23);
            f(self.0, o)
        }
    }
    pub unsafe fn same(&self, a: jobject, b: jobject) -> bool {
        let f: unsafe extern "system" fn(RawIface, jobject, jobject) -> jboolean = slot(self.0, 24);
        f(self.0, a, b) != 0
    }
    pub unsafe fn object_class(&self, o: jobject) -> jclass {
        let f: unsafe extern "system" fn(RawIface, jobject) -> jclass = slot(self.0, 31);
        f(self.0, o)
    }
    /// `None` (and the exception cleared) when the method does not exist.
    pub unsafe fn method(&self, cls: jclass, name: &CStr, sig: &CStr) -> Option<jmethodID> {
        if cls.is_null() {
            return None;
        }
        let f: unsafe extern "system" fn(RawIface, jclass, *const c_char, *const c_char) -> jmethodID = slot(self.0, 33);
        let m = f(self.0, cls, name.as_ptr(), sig.as_ptr());
        if self.clear() || m.is_null() {
            None
        } else {
            Some(m)
        }
    }
    /// Calls a no-argument method returning an object; `null` on exception.
    pub unsafe fn call_object(&self, o: jobject, m: jmethodID) -> jobject {
        let f: unsafe extern "system" fn(RawIface, jobject, jmethodID, *const u64) -> jobject = slot(self.0, 36);
        let args = [0u64; 1];
        let r = f(self.0, o, m, args.as_ptr());
        if self.clear() {
            self.delete_local(r);
            return null_mut();
        }
        r
    }
    pub unsafe fn call_bool(&self, o: jobject, m: jmethodID) -> Option<bool> {
        let f: unsafe extern "system" fn(RawIface, jobject, jmethodID, *const u64) -> jboolean = slot(self.0, 39);
        let args = [0u64; 1];
        let r = f(self.0, o, m, args.as_ptr());
        if self.clear() {
            None
        } else {
            Some(r != 0)
        }
    }
    pub unsafe fn field(&self, cls: jclass, name: &CStr, sig: &CStr) -> Option<jfieldID> {
        if cls.is_null() {
            return None;
        }
        let f: unsafe extern "system" fn(RawIface, jclass, *const c_char, *const c_char) -> jfieldID = slot(self.0, 94);
        let id = f(self.0, cls, name.as_ptr(), sig.as_ptr());
        if self.clear() || id.is_null() {
            None
        } else {
            Some(id)
        }
    }
    pub unsafe fn get_object_field(&self, o: jobject, id: jfieldID) -> jobject {
        let f: unsafe extern "system" fn(RawIface, jobject, jfieldID) -> jobject = slot(self.0, 95);
        let r = f(self.0, o, id);
        self.clear();
        r
    }
    /// A `java.lang.String` as a Rust string.
    pub unsafe fn string(&self, s: jobject) -> Option<String> {
        if s.is_null() {
            return None;
        }
        let get: unsafe extern "system" fn(RawIface, jobject, *mut jboolean) -> *const c_char = slot(self.0, 169);
        let rel: unsafe extern "system" fn(RawIface, jobject, *const c_char) = slot(self.0, 170);
        let p = get(self.0, s, null_mut());
        if p.is_null() {
            self.clear();
            return None;
        }
        let out = cstr(p);
        rel(self.0, s, p);
        Some(out)
    }
    pub unsafe fn static_method(&self, cls: jclass, name: &CStr, sig: &CStr) -> Option<jmethodID> {
        if cls.is_null() {
            return None;
        }
        let f: unsafe extern "system" fn(RawIface, jclass, *const c_char, *const c_char) -> jmethodID = slot(self.0, 113);
        let m = f(self.0, cls, name.as_ptr(), sig.as_ptr());
        if self.clear() || m.is_null() {
            None
        } else {
            Some(m)
        }
    }
    /// Calls a static method taking one object argument and returning an object.
    pub unsafe fn call_static_object1(&self, cls: jclass, m: jmethodID, arg: jobject) -> jobject {
        let f: unsafe extern "system" fn(RawIface, jclass, jmethodID, *const u64) -> jobject = slot(self.0, 116);
        let args = [arg as u64];
        let r = f(self.0, cls, m, args.as_ptr());
        if self.clear() {
            self.delete_local(r);
            return null_mut();
        }
        r
    }
    pub unsafe fn new_string(&self, s: &CStr) -> jobject {
        let f: unsafe extern "system" fn(RawIface, *const c_char) -> jobject = slot(self.0, 167);
        let r = f(self.0, s.as_ptr());
        self.clear();
        r
    }
    pub unsafe fn array_len(&self, a: jobject) -> jint {
        let f: unsafe extern "system" fn(RawIface, jobject) -> jint = slot(self.0, 171);
        f(self.0, a)
    }
    pub unsafe fn array_get(&self, a: jobject, i: jint) -> jobject {
        let f: unsafe extern "system" fn(RawIface, jobject, jint) -> jobject = slot(self.0, 173);
        let r = f(self.0, a, i);
        self.clear();
        r
    }
}

// ---------------------------------------------------------------------------
// jvmtiEnv
// ---------------------------------------------------------------------------

#[derive(Clone, Copy)]
pub struct Ti(pub RawIface);

/// JVMTI error code (`JVMTI_ERROR_NONE` = 0).
pub type TiResult = jint;

impl Ti {
    pub unsafe fn deallocate<T>(&self, p: *mut T) {
        if !p.is_null() {
            let f: unsafe extern "system" fn(RawIface, *mut u8) -> TiResult = slot(self.0, 46);
            f(self.0, p as *mut u8);
        }
    }
    /// Takes ownership of a JVMTI-allocated string.
    pub unsafe fn take_string(&self, p: *mut c_char) -> String {
        let s = cstr(p);
        self.deallocate(p);
        s
    }
    pub unsafe fn version(&self) -> jint {
        let f: unsafe extern "system" fn(RawIface, *mut jint) -> TiResult = slot(self.0, 87);
        let mut v = 0;
        f(self.0, &mut v);
        v
    }
    pub unsafe fn potential_capabilities(&self) -> Capabilities {
        let f: unsafe extern "system" fn(RawIface, *mut Capabilities) -> TiResult = slot(self.0, 139);
        let mut c = Capabilities::default();
        f(self.0, &mut c);
        c
    }
    pub unsafe fn add_capabilities(&self, c: &Capabilities) -> TiResult {
        let f: unsafe extern "system" fn(RawIface, *const Capabilities) -> TiResult = slot(self.0, 141);
        f(self.0, c)
    }
    pub unsafe fn dispose(&self) {
        let f: unsafe extern "system" fn(RawIface) -> TiResult = slot(self.0, 126);
        f(self.0);
    }
    pub unsafe fn loaded_classes(&self) -> Result<(jint, *mut jclass), TiResult> {
        let f: unsafe extern "system" fn(RawIface, *mut jint, *mut *mut jclass) -> TiResult = slot(self.0, 77);
        let (mut n, mut p) = (0, null_mut());
        match f(self.0, &mut n, &mut p) {
            0 => Ok((n, p)),
            e => Err(e),
        }
    }
    /// JNI signature (`Lnet/foo/Bar;`) of a class.
    pub unsafe fn class_signature(&self, c: jclass) -> Option<String> {
        let f: unsafe extern "system" fn(RawIface, jclass, *mut *mut c_char, *mut *mut c_char) -> TiResult = slot(self.0, 47);
        let mut sig = null_mut();
        if f(self.0, c, &mut sig, null_mut()) != 0 {
            return None;
        }
        Some(self.take_string(sig))
    }
    pub unsafe fn class_status(&self, c: jclass) -> jint {
        let f: unsafe extern "system" fn(RawIface, jclass, *mut jint) -> TiResult = slot(self.0, 48);
        let mut s = 0;
        f(self.0, c, &mut s);
        s
    }
    pub unsafe fn class_loader(&self, c: jclass) -> jobject {
        let f: unsafe extern "system" fn(RawIface, jclass, *mut jobject) -> TiResult = slot(self.0, 56);
        let mut l = null_mut();
        if f(self.0, c, &mut l) != 0 {
            return null_mut();
        }
        l
    }
    pub unsafe fn hash_code(&self, o: jobject) -> jint {
        let f: unsafe extern "system" fn(RawIface, jobject, *mut jint) -> TiResult = slot(self.0, 57);
        let mut h = 0;
        f(self.0, o, &mut h);
        h
    }
    /// Raw constant pool bytes (JVMTI-allocated; release with `deallocate`).
    pub unsafe fn constant_pool(&self, c: jclass) -> Result<(*mut u8, usize), TiResult> {
        let f: unsafe extern "system" fn(RawIface, jclass, *mut jint, *mut jint, *mut *mut u8) -> TiResult = slot(self.0, 145);
        let (mut count, mut bytes, mut p) = (0, 0, null_mut());
        match f(self.0, c, &mut count, &mut bytes, &mut p) {
            0 => Ok((p, bytes.max(0) as usize)),
            e => Err(e),
        }
    }
    pub unsafe fn method_name(&self, m: jmethodID) -> Option<String> {
        let f: unsafe extern "system" fn(RawIface, jmethodID, *mut *mut c_char, *mut *mut c_char, *mut *mut c_char) -> TiResult =
            slot(self.0, 63);
        let mut name = null_mut();
        if f(self.0, m, &mut name, null_mut(), null_mut()) != 0 {
            return None;
        }
        Some(self.take_string(name))
    }
    /// `IsMethodObsolete`: the method belongs to a class version that was
    /// redefined or retransformed while the method was running.
    pub unsafe fn is_method_obsolete(&self, m: jmethodID) -> bool {
        let f: unsafe extern "system" fn(RawIface, jmethodID, *mut jboolean) -> TiResult = slot(self.0, 90);
        let mut b: jboolean = 0;
        f(self.0, m, &mut b) == 0 && b != 0
    }
    pub unsafe fn method_class(&self, m: jmethodID) -> jclass {
        let f: unsafe extern "system" fn(RawIface, jmethodID, *mut jclass) -> TiResult = slot(self.0, 64);
        let mut c = null_mut();
        if f(self.0, m, &mut c) != 0 {
            return null_mut();
        }
        c
    }
    pub unsafe fn all_stack_traces(&self, depth: jint) -> Result<(*mut StackInfoRaw, jint), TiResult> {
        let f: unsafe extern "system" fn(RawIface, jint, *mut *mut StackInfoRaw, *mut jint) -> TiResult = slot(self.0, 99);
        let (mut p, mut n) = (null_mut(), 0);
        match f(self.0, depth, &mut p, &mut n) {
            0 => Ok((p, n)),
            e => Err(e),
        }
    }
    pub unsafe fn thread_info(&self, t: jthread) -> Option<ThreadInfoRaw> {
        let f: unsafe extern "system" fn(RawIface, jthread, *mut ThreadInfoRaw) -> TiResult = slot(self.0, 8);
        let mut info: ThreadInfoRaw = std::mem::zeroed();
        (f(self.0, t, &mut info) == 0).then_some(info)
    }
    pub unsafe fn thread_group_name(&self, g: jobject) -> String {
        if g.is_null() {
            return String::new();
        }
        let f: unsafe extern "system" fn(RawIface, jobject, *mut ThreadGroupInfoRaw) -> TiResult = slot(self.0, 13);
        let mut info: ThreadGroupInfoRaw = std::mem::zeroed();
        if f(self.0, g, &mut info) != 0 {
            return String::new();
        }
        // `info.parent` is a local reference released with the caller's frame
        self.take_string(info.name)
    }
    pub unsafe fn iterate_heap(&self, klass: jclass, cb: &HeapCallbacks) -> TiResult {
        let f: unsafe extern "system" fn(RawIface, jint, jclass, *const HeapCallbacks, *const c_void) -> TiResult = slot(self.0, 115);
        f(self.0, 0, klass, cb, std::ptr::null())
    }
    pub unsafe fn objects_with_tag(&self, tag: jlong) -> Result<(jint, *mut jobject), TiResult> {
        let f: unsafe extern "system" fn(RawIface, jint, *const jlong, *mut jint, *mut *mut jobject, *mut *mut jlong) -> TiResult =
            slot(self.0, 113);
        let (mut n, mut objs) = (0, null_mut());
        match f(self.0, 1, &tag, &mut n, &mut objs, null_mut()) {
            0 => Ok((n, objs)),
            e => Err(e),
        }
    }
    pub unsafe fn property_keys(&self) -> Vec<String> {
        let f: unsafe extern "system" fn(RawIface, *mut jint, *mut *mut *mut c_char) -> TiResult = slot(self.0, 129);
        let (mut n, mut p) = (0, null_mut());
        if f(self.0, &mut n, &mut p) != 0 || p.is_null() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(n.max(0) as usize);
        for i in 0..n.max(0) as usize {
            out.push(self.take_string(*p.add(i)));
        }
        self.deallocate(p);
        out
    }
    pub unsafe fn property(&self, key: &CStr) -> Option<String> {
        let f: unsafe extern "system" fn(RawIface, *const c_char, *mut *mut c_char) -> TiResult = slot(self.0, 130);
        let mut v = null_mut();
        if f(self.0, key.as_ptr(), &mut v) != 0 {
            return None;
        }
        Some(self.take_string(v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_bits() {
        let c = Capabilities::default().with(CAN_TAG_OBJECTS).with(CAN_GET_CONSTANT_POOL);
        assert_eq!(c.0, [1, 1 << 3, 0, 0]);
        assert!(c.has(CAN_GET_CONSTANT_POOL) && !c.has(CAN_GET_SOURCE_FILE_NAME));
        assert_eq!(std::mem::size_of::<Capabilities>(), 16);
        assert_eq!(std::mem::size_of::<HeapCallbacks>(), 16 * std::mem::size_of::<usize>());
    }
}
