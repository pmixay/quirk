//! Integrity of the JVM's own interfaces.
//!
//! A cheat already inside the game can hide from tools like this probe by
//! hooking the JNI or JVMTI functions they call (`GetLoadedClasses`,
//! `GetConstantPool`...), either by replacing entries of the function tables
//! or by patching a jump into the first bytes of the functions. Every table
//! entry must point into the JVM library and no entry point may jump out of
//! it. Read-only: tables and code are only read.

use quirk_proto::probe::{InterfaceHook, InterfaceReport};

use crate::ffi::RawIface;

/// Function names by table slot, from the JDK 21 `jni.h` / `jvmti.h` (empty:
/// reserved slot). The tables are append-only.
pub const JNI_FUNCTIONS: [&str; 235] = [
    "",
    "",
    "",
    "",
    "GetVersion",
    "DefineClass",
    "FindClass",
    "FromReflectedMethod",
    "FromReflectedField",
    "ToReflectedMethod",
    "GetSuperclass",
    "IsAssignableFrom",
    "ToReflectedField",
    "Throw",
    "ThrowNew",
    "ExceptionOccurred",
    "ExceptionDescribe",
    "ExceptionClear",
    "FatalError",
    "PushLocalFrame",
    "PopLocalFrame",
    "NewGlobalRef",
    "DeleteGlobalRef",
    "DeleteLocalRef",
    "IsSameObject",
    "NewLocalRef",
    "EnsureLocalCapacity",
    "AllocObject",
    "NewObject",
    "NewObjectV",
    "NewObjectA",
    "GetObjectClass",
    "IsInstanceOf",
    "GetMethodID",
    "CallObjectMethod",
    "CallObjectMethodV",
    "CallObjectMethodA",
    "CallBooleanMethod",
    "CallBooleanMethodV",
    "CallBooleanMethodA",
    "CallByteMethod",
    "CallByteMethodV",
    "CallByteMethodA",
    "CallCharMethod",
    "CallCharMethodV",
    "CallCharMethodA",
    "CallShortMethod",
    "CallShortMethodV",
    "CallShortMethodA",
    "CallIntMethod",
    "CallIntMethodV",
    "CallIntMethodA",
    "CallLongMethod",
    "CallLongMethodV",
    "CallLongMethodA",
    "CallFloatMethod",
    "CallFloatMethodV",
    "CallFloatMethodA",
    "CallDoubleMethod",
    "CallDoubleMethodV",
    "CallDoubleMethodA",
    "CallVoidMethod",
    "CallVoidMethodV",
    "CallVoidMethodA",
    "CallNonvirtualObjectMethod",
    "CallNonvirtualObjectMethodV",
    "CallNonvirtualObjectMethodA",
    "CallNonvirtualBooleanMethod",
    "CallNonvirtualBooleanMethodV",
    "CallNonvirtualBooleanMethodA",
    "CallNonvirtualByteMethod",
    "CallNonvirtualByteMethodV",
    "CallNonvirtualByteMethodA",
    "CallNonvirtualCharMethod",
    "CallNonvirtualCharMethodV",
    "CallNonvirtualCharMethodA",
    "CallNonvirtualShortMethod",
    "CallNonvirtualShortMethodV",
    "CallNonvirtualShortMethodA",
    "CallNonvirtualIntMethod",
    "CallNonvirtualIntMethodV",
    "CallNonvirtualIntMethodA",
    "CallNonvirtualLongMethod",
    "CallNonvirtualLongMethodV",
    "CallNonvirtualLongMethodA",
    "CallNonvirtualFloatMethod",
    "CallNonvirtualFloatMethodV",
    "CallNonvirtualFloatMethodA",
    "CallNonvirtualDoubleMethod",
    "CallNonvirtualDoubleMethodV",
    "CallNonvirtualDoubleMethodA",
    "CallNonvirtualVoidMethod",
    "CallNonvirtualVoidMethodV",
    "CallNonvirtualVoidMethodA",
    "GetFieldID",
    "GetObjectField",
    "GetBooleanField",
    "GetByteField",
    "GetCharField",
    "GetShortField",
    "GetIntField",
    "GetLongField",
    "GetFloatField",
    "GetDoubleField",
    "SetObjectField",
    "SetBooleanField",
    "SetByteField",
    "SetCharField",
    "SetShortField",
    "SetIntField",
    "SetLongField",
    "SetFloatField",
    "SetDoubleField",
    "GetStaticMethodID",
    "CallStaticObjectMethod",
    "CallStaticObjectMethodV",
    "CallStaticObjectMethodA",
    "CallStaticBooleanMethod",
    "CallStaticBooleanMethodV",
    "CallStaticBooleanMethodA",
    "CallStaticByteMethod",
    "CallStaticByteMethodV",
    "CallStaticByteMethodA",
    "CallStaticCharMethod",
    "CallStaticCharMethodV",
    "CallStaticCharMethodA",
    "CallStaticShortMethod",
    "CallStaticShortMethodV",
    "CallStaticShortMethodA",
    "CallStaticIntMethod",
    "CallStaticIntMethodV",
    "CallStaticIntMethodA",
    "CallStaticLongMethod",
    "CallStaticLongMethodV",
    "CallStaticLongMethodA",
    "CallStaticFloatMethod",
    "CallStaticFloatMethodV",
    "CallStaticFloatMethodA",
    "CallStaticDoubleMethod",
    "CallStaticDoubleMethodV",
    "CallStaticDoubleMethodA",
    "CallStaticVoidMethod",
    "CallStaticVoidMethodV",
    "CallStaticVoidMethodA",
    "GetStaticFieldID",
    "GetStaticObjectField",
    "GetStaticBooleanField",
    "GetStaticByteField",
    "GetStaticCharField",
    "GetStaticShortField",
    "GetStaticIntField",
    "GetStaticLongField",
    "GetStaticFloatField",
    "GetStaticDoubleField",
    "SetStaticObjectField",
    "SetStaticBooleanField",
    "SetStaticByteField",
    "SetStaticCharField",
    "SetStaticShortField",
    "SetStaticIntField",
    "SetStaticLongField",
    "SetStaticFloatField",
    "SetStaticDoubleField",
    "NewString",
    "GetStringLength",
    "GetStringChars",
    "ReleaseStringChars",
    "NewStringUTF",
    "GetStringUTFLength",
    "GetStringUTFChars",
    "ReleaseStringUTFChars",
    "GetArrayLength",
    "NewObjectArray",
    "GetObjectArrayElement",
    "SetObjectArrayElement",
    "NewBooleanArray",
    "NewByteArray",
    "NewCharArray",
    "NewShortArray",
    "NewIntArray",
    "NewLongArray",
    "NewFloatArray",
    "NewDoubleArray",
    "GetBooleanArrayElements",
    "GetByteArrayElements",
    "GetCharArrayElements",
    "GetShortArrayElements",
    "GetIntArrayElements",
    "GetLongArrayElements",
    "GetFloatArrayElements",
    "GetDoubleArrayElements",
    "ReleaseBooleanArrayElements",
    "ReleaseByteArrayElements",
    "ReleaseCharArrayElements",
    "ReleaseShortArrayElements",
    "ReleaseIntArrayElements",
    "ReleaseLongArrayElements",
    "ReleaseFloatArrayElements",
    "ReleaseDoubleArrayElements",
    "GetBooleanArrayRegion",
    "GetByteArrayRegion",
    "GetCharArrayRegion",
    "GetShortArrayRegion",
    "GetIntArrayRegion",
    "GetLongArrayRegion",
    "GetFloatArrayRegion",
    "GetDoubleArrayRegion",
    "SetBooleanArrayRegion",
    "SetByteArrayRegion",
    "SetCharArrayRegion",
    "SetShortArrayRegion",
    "SetIntArrayRegion",
    "SetLongArrayRegion",
    "SetFloatArrayRegion",
    "SetDoubleArrayRegion",
    "RegisterNatives",
    "UnregisterNatives",
    "MonitorEnter",
    "MonitorExit",
    "GetJavaVM",
    "GetStringRegion",
    "GetStringUTFRegion",
    "GetPrimitiveArrayCritical",
    "ReleasePrimitiveArrayCritical",
    "GetStringCritical",
    "ReleaseStringCritical",
    "NewWeakGlobalRef",
    "DeleteWeakGlobalRef",
    "ExceptionCheck",
    "NewDirectByteBuffer",
    "GetDirectBufferAddress",
    "GetDirectBufferCapacity",
    "GetObjectRefType",
    "GetModule",
    "IsVirtualThread",
];
pub const JVMTI_FUNCTIONS: [&str; 156] = [
    "",
    "SetEventNotificationMode",
    "GetAllModules",
    "GetAllThreads",
    "SuspendThread",
    "ResumeThread",
    "StopThread",
    "InterruptThread",
    "GetThreadInfo",
    "GetOwnedMonitorInfo",
    "GetCurrentContendedMonitor",
    "RunAgentThread",
    "GetTopThreadGroups",
    "GetThreadGroupInfo",
    "GetThreadGroupChildren",
    "GetFrameCount",
    "GetThreadState",
    "GetCurrentThread",
    "GetFrameLocation",
    "NotifyFramePop",
    "GetLocalObject",
    "GetLocalInt",
    "GetLocalLong",
    "GetLocalFloat",
    "GetLocalDouble",
    "SetLocalObject",
    "SetLocalInt",
    "SetLocalLong",
    "SetLocalFloat",
    "SetLocalDouble",
    "CreateRawMonitor",
    "DestroyRawMonitor",
    "RawMonitorEnter",
    "RawMonitorExit",
    "RawMonitorWait",
    "RawMonitorNotify",
    "RawMonitorNotifyAll",
    "SetBreakpoint",
    "ClearBreakpoint",
    "GetNamedModule",
    "SetFieldAccessWatch",
    "ClearFieldAccessWatch",
    "SetFieldModificationWatch",
    "ClearFieldModificationWatch",
    "IsModifiableClass",
    "Allocate",
    "Deallocate",
    "GetClassSignature",
    "GetClassStatus",
    "GetSourceFileName",
    "GetClassModifiers",
    "GetClassMethods",
    "GetClassFields",
    "GetImplementedInterfaces",
    "IsInterface",
    "IsArrayClass",
    "GetClassLoader",
    "GetObjectHashCode",
    "GetObjectMonitorUsage",
    "GetFieldName",
    "GetFieldDeclaringClass",
    "GetFieldModifiers",
    "IsFieldSynthetic",
    "GetMethodName",
    "GetMethodDeclaringClass",
    "GetMethodModifiers",
    "",
    "GetMaxLocals",
    "GetArgumentsSize",
    "GetLineNumberTable",
    "GetMethodLocation",
    "GetLocalVariableTable",
    "SetNativeMethodPrefix",
    "SetNativeMethodPrefixes",
    "GetBytecodes",
    "IsMethodNative",
    "IsMethodSynthetic",
    "GetLoadedClasses",
    "GetClassLoaderClasses",
    "PopFrame",
    "ForceEarlyReturnObject",
    "ForceEarlyReturnInt",
    "ForceEarlyReturnLong",
    "ForceEarlyReturnFloat",
    "ForceEarlyReturnDouble",
    "ForceEarlyReturnVoid",
    "RedefineClasses",
    "GetVersionNumber",
    "GetCapabilities",
    "GetSourceDebugExtension",
    "IsMethodObsolete",
    "SuspendThreadList",
    "ResumeThreadList",
    "AddModuleReads",
    "AddModuleExports",
    "AddModuleOpens",
    "AddModuleUses",
    "AddModuleProvides",
    "IsModifiableModule",
    "GetAllStackTraces",
    "GetThreadListStackTraces",
    "GetThreadLocalStorage",
    "SetThreadLocalStorage",
    "GetStackTrace",
    "",
    "GetTag",
    "SetTag",
    "ForceGarbageCollection",
    "IterateOverObjectsReachableFromObject",
    "IterateOverReachableObjects",
    "IterateOverHeap",
    "IterateOverInstancesOfClass",
    "",
    "GetObjectsWithTags",
    "FollowReferences",
    "IterateThroughHeap",
    "",
    "SuspendAllVirtualThreads",
    "ResumeAllVirtualThreads",
    "SetJNIFunctionTable",
    "GetJNIFunctionTable",
    "SetEventCallbacks",
    "GenerateEvents",
    "GetExtensionFunctions",
    "GetExtensionEvents",
    "SetExtensionEventCallback",
    "DisposeEnvironment",
    "GetErrorName",
    "GetJLocationFormat",
    "GetSystemProperties",
    "GetSystemProperty",
    "SetSystemProperty",
    "GetPhase",
    "GetCurrentThreadCpuTimerInfo",
    "GetCurrentThreadCpuTime",
    "GetThreadCpuTimerInfo",
    "GetThreadCpuTime",
    "GetTimerInfo",
    "GetTime",
    "GetPotentialCapabilities",
    "",
    "AddCapabilities",
    "RelinquishCapabilities",
    "GetAvailableProcessors",
    "GetClassVersionNumbers",
    "GetConstantPool",
    "GetEnvironmentLocalStorage",
    "SetEnvironmentLocalStorage",
    "AddToBootstrapClassLoaderSearch",
    "SetVerboseFlag",
    "AddToSystemClassLoaderSearch",
    "RetransformClasses",
    "GetOwnedMonitorStackDepthInfo",
    "GetObjectSize",
    "GetLocalInstance",
    "SetHeapSamplingInterval",
];

/// JNI `Get<Primitive>Field` slots. HotSpot replaces them at startup with
/// fast accessor stubs it generates in its code cache (`UseFastJNIAccessors`),
/// so they legitimately point outside the JVM library, into unbacked memory.
pub const FAST_ACCESSOR_SLOTS: std::ops::RangeInclusive<u32> = 96..=103;

/// Drops the JVM's own fast accessor stubs: `Get<Primitive>Field` entries
/// that point into unbacked memory, all inside one memory region (the code
/// cache; `region_of` gives a region's base). Pointing into another library,
/// or into several regions, stays a hook.
pub fn drop_fast_accessors(hooks: &mut Vec<InterfaceHook>, region_of: &dyn Fn(u64) -> Option<u64>) {
    let fast =
        |h: &InterfaceHook| h.table == "jni" && h.kind == "table" && h.target_module.is_none() && FAST_ACCESSOR_SLOTS.contains(&h.index);
    let regions: Vec<Option<u64>> = hooks.iter().filter(|h| fast(h)).map(|h| region_of(h.target)).collect();
    if let Some(Some(first)) = regions.first() {
        if regions.iter().all(|r| *r == Some(*first)) {
            hooks.retain(|h| !fast(h));
        }
    }
}

/// `JavaVM` invocation interface: 3 reserved slots, then 5 functions.
pub const VM_FUNCTIONS: [&str; 8] =
    ["", "", "", "DestroyJavaVM", "AttachCurrentThread", "DetachCurrentThread", "GetEnv", "AttachCurrentThreadAsDaemon"];

/// Slots of the JNI table for a JNI version: Java 8 has 233, `GetModule`
/// (Java 9) and `IsVirtualThread` (Java 19) were appended later.
pub fn jni_slots(version: i32) -> usize {
    if version >= 0x0013_0000 {
        235
    } else if version >= 0x0009_0000 {
        234
    } else {
        233
    }
}

/// Slots of the JVMTI table: `SetHeapSamplingInterval` was appended in Java 11.
pub fn jvmti_slots(version: u32) -> usize {
    let major = (version >> 16) & 0x0fff;
    if major >= 11 {
        156
    } else {
        155
    }
}

/// A loaded library: name and the address ranges it occupies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Module {
    pub name: String,
    pub ranges: Vec<(usize, usize)>,
}

impl Module {
    pub fn contains(&self, addr: usize) -> bool {
        self.ranges.iter().any(|&(a, b)| addr >= a && addr < b)
    }
}

/// Where a jump at `addr` (whose first bytes are `code`) goes, for the
/// patterns hooking libraries write: `jmp rel32`, `jmp rel8`,
/// `jmp [rip+disp32]`, `mov rax|r11, imm64; jmp|push+ret`, `push imm32; ret`
/// and `push lo; mov [rsp+4], hi; ret`. An `endbr64` in front is skipped.
/// `read_ptr` reads the pointer of an indirect jump (None: unreadable).
pub fn jump_target(code: &[u8], addr: usize, read_ptr: &dyn Fn(usize) -> Option<usize>) -> Option<usize> {
    let (code, addr) = if code.starts_with(&[0xF3, 0x0F, 0x1E, 0xFA]) { (&code[4..], addr + 4) } else { (code, addr) };
    let i32_at = |o: usize| code.get(o..o + 4).map(|b| i32::from_le_bytes([b[0], b[1], b[2], b[3]]) as isize);
    let u32_at = |o: usize| code.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    let u64_at = |o: usize| code.get(o..o + 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()) as usize);
    match code {
        [0xE9, ..] => Some(addr.wrapping_add(5).wrapping_add_signed(i32_at(1)?)),
        [0xEB, r, ..] => Some(addr.wrapping_add(2).wrapping_add_signed(*r as i8 as isize)),
        [0xFF, 0x25, ..] => read_ptr(addr.wrapping_add(6).wrapping_add_signed(i32_at(2)?)).or(Some(0)),
        // mov rax, imm64 ; jmp rax | push rax; ret
        [0x48, 0xB8, ..] if matches!(code.get(10..12), Some([0xFF, 0xE0])) || matches!(code.get(10..12), Some([0x50, 0xC3])) => u64_at(2),
        // mov r11, imm64 ; jmp r11
        [0x49, 0xBB, ..] if matches!(code.get(10..13), Some([0x41, 0xFF, 0xE3])) => u64_at(2),
        // push imm32 ; ret
        [0x68, ..] if code.get(5) == Some(&0xC3) => u32_at(1),
        // push lo ; mov dword [rsp+4], hi ; ret
        [0x68, ..] if matches!(code.get(5..9), Some([0xC7, 0x44, 0x24, 0x04])) && code.get(13) == Some(&0xC3) => {
            Some(u32_at(1)? | (u32_at(9)? << 32))
        }
        _ => None,
    }
}

/// Follows up to three jumps that stay inside `module` (a short jump to a
/// code cave that jumps out). Returns the first destination outside it.
pub fn escape(
    addr: usize,
    module: &Module,
    read_code: &dyn Fn(usize) -> Option<[u8; 16]>,
    read_ptr: &dyn Fn(usize) -> Option<usize>,
) -> Option<usize> {
    let mut at = addr;
    for _ in 0..3 {
        let code = read_code(at)?;
        let dest = jump_target(&code, at, read_ptr)?;
        if dest == 0 || !module.contains(dest) {
            return Some(dest);
        }
        at = dest;
    }
    None
}

/// Checks the JavaVM, JNIEnv and jvmtiEnv tables.
///
/// # Safety
/// The interfaces must be live pointers of this JVM.
pub unsafe fn check(vm: RawIface, jni: RawIface, ti: RawIface, jni_version: i32, jvmti_version: u32) -> InterfaceReport {
    let mut r = InterfaceReport::default();
    let tables: [(&str, RawIface, usize, &[&str]); 3] = [
        ("jni", jni, jni_slots(jni_version), &JNI_FUNCTIONS),
        ("jvmti", ti, jvmti_slots(jvmti_version), &JVMTI_FUNCTIONS),
        ("vm", vm, VM_FUNCTIONS.len(), &VM_FUNCTIONS),
    ];
    let entries = |iface: RawIface, n: usize| -> Vec<usize> { (0..n).map(|i| *(*iface).add(i) as usize).collect() };
    let all: Vec<usize> = tables.iter().flat_map(|(_, iface, n, _)| entries(*iface, *n)).filter(|&p| p != 0).collect();
    let Some(jvm) = sys::jvm_module(&all) else {
        r.error = Some("the JVM library was not found".into());
        return r;
    };
    r.jvm_module = jvm.name.clone();
    r.checked = true;
    let read_code = |a: usize| -> Option<[u8; 16]> {
        // only code inside the JVM library is read (always mapped)
        if !jvm.contains(a) || !jvm.contains(a + 15) {
            return None;
        }
        let mut b = [0u8; 16];
        std::ptr::copy_nonoverlapping(a as *const u8, b.as_mut_ptr(), 16);
        Some(b)
    };
    let read_ptr = |a: usize| -> Option<usize> {
        if !jvm.contains(a) || !jvm.contains(a + 7) {
            return None;
        }
        Some(std::ptr::read_unaligned(a as *const usize))
    };
    for (table, iface, n, names) in tables {
        let tbl = *iface as usize;
        if !jvm.contains(tbl) {
            r.hooks.push(InterfaceHook {
                table: table.into(),
                index: 0,
                function: String::new(),
                kind: "table_moved".into(),
                target: tbl as u64,
                target_module: sys::module_name(tbl),
            });
        }
        let list = entries(iface, n);
        match table {
            "jni" => r.jni_entries = list.len() as u32,
            "jvmti" => r.jvmti_entries = list.len() as u32,
            _ => {}
        }
        for (i, &f) in list.iter().enumerate() {
            if f == 0 {
                continue;
            }
            let function = names.get(i).copied().unwrap_or("").to_string();
            if function.is_empty() {
                // a reserved slot: never called, so a value there is not a hook
                if r.reserved.len() < 16 {
                    r.reserved.push(InterfaceHook {
                        table: table.into(),
                        index: i as u32,
                        function,
                        kind: "reserved".into(),
                        target: f as u64,
                        target_module: sys::module_name(f),
                    });
                }
                continue;
            }
            if !jvm.contains(f) {
                r.hooks.push(InterfaceHook {
                    table: table.into(),
                    index: i as u32,
                    function,
                    kind: "table".into(),
                    target: f as u64,
                    target_module: sys::module_name(f),
                });
            } else if let Some(dest) = escape(f, &jvm, &read_code, &read_ptr) {
                r.hooks.push(InterfaceHook {
                    table: table.into(),
                    index: i as u32,
                    function,
                    kind: "inline".into(),
                    target: dest as u64,
                    target_module: if dest == 0 { None } else { sys::module_name(dest) },
                });
            }
            if r.hooks.len() >= 64 {
                break;
            }
        }
    }
    drop_fast_accessors(&mut r.hooks, &|a| sys::region_base(a as usize).map(|b| b as u64));
    r
}

#[cfg(windows)]
mod sys {
    use super::*;
    use windows_sys::Win32::Foundation::HMODULE;
    use windows_sys::Win32::System::LibraryLoader::{
        GetModuleFileNameW, GetModuleHandleExW, GetModuleHandleW, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
        GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
    };

    unsafe fn image(h: HMODULE) -> Module {
        let base = h as usize;
        let e_lfanew = std::ptr::read_unaligned((base + 0x3C) as *const u32) as usize;
        // SizeOfImage: offset 56 of the optional header (PE32 and PE32+)
        let size = std::ptr::read_unaligned((base + e_lfanew + 24 + 56) as *const u32) as usize;
        let mut buf = [0u16; 520];
        let n = GetModuleFileNameW(h, buf.as_mut_ptr(), buf.len() as u32) as usize;
        let path = String::from_utf16_lossy(&buf[..n]);
        let name = path.rsplit(['\\', '/']).next().unwrap_or(&path).to_string();
        Module { name, ranges: vec![(base, base + size)] }
    }

    unsafe fn handle_at(addr: usize) -> Option<HMODULE> {
        let mut h: HMODULE = std::ptr::null_mut();
        let flags = GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT;
        (GetModuleHandleExW(flags, addr as *const u16, &mut h) != 0 && !h.is_null()).then_some(h)
    }

    pub unsafe fn module_name(addr: usize) -> Option<String> {
        handle_at(addr).map(|h| image(h).name)
    }

    /// Base of the allocation holding `addr` (one reservation, e.g. the code cache).
    pub fn region_base(addr: usize) -> Option<usize> {
        use windows_sys::Win32::System::Memory::{VirtualQuery, MEMORY_BASIC_INFORMATION};
        // SAFETY: VirtualQuery only reads the address space layout
        unsafe {
            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            let n = VirtualQuery(addr as *const _, &mut mbi, std::mem::size_of::<MEMORY_BASIC_INFORMATION>());
            (n != 0).then_some(mbi.AllocationBase as usize)
        }
    }

    /// The library holding most table entries: `jvm.dll` on HotSpot, the
    /// VM library `jvm.dll` forwards to on OpenJ9. A hook cannot win the vote.
    pub unsafe fn jvm_module(entries: &[usize]) -> Option<Module> {
        let mut votes: Vec<(HMODULE, usize)> = Vec::new();
        for &e in entries {
            if let Some(h) = handle_at(e) {
                match votes.iter_mut().find(|(m, _)| *m == h) {
                    Some(v) => v.1 += 1,
                    None => votes.push((h, 1)),
                }
            }
        }
        if let Some((h, _)) = votes.iter().max_by_key(|(_, n)| *n) {
            return Some(image(*h));
        }
        let name: Vec<u16> = "jvm.dll".encode_utf16().chain(std::iter::once(0)).collect();
        let h = GetModuleHandleW(name.as_ptr());
        (!h.is_null()).then(|| image(h))
    }
}

#[cfg(not(windows))]
mod sys {
    use super::*;
    use std::collections::HashMap;

    fn maps() -> Vec<(usize, usize, String)> {
        let text = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
        text.lines()
            .filter_map(|l| {
                let mut it = l.split_whitespace();
                let range = it.next()?;
                let path = it.nth(4).unwrap_or("").to_string();
                let (a, b) = range.split_once('-')?;
                Some((usize::from_str_radix(a, 16).ok()?, usize::from_str_radix(b, 16).ok()?, path))
            })
            .collect()
    }

    fn module_of(maps: &[(usize, usize, String)], addr: usize) -> Option<Module> {
        let (_, _, path) = maps.iter().find(|(a, b, p)| addr >= *a && addr < *b && p.starts_with('/'))?;
        let ranges = maps.iter().filter(|(_, _, p)| p == path).map(|(a, b, _)| (*a, *b)).collect();
        Some(Module { name: path.rsplit('/').next().unwrap_or(path).to_string(), ranges })
    }

    pub unsafe fn module_name(addr: usize) -> Option<String> {
        module_of(&maps(), addr).map(|m| m.name)
    }

    /// Start of the run of contiguous anonymous mappings holding `addr`.
    pub fn region_base(addr: usize) -> Option<usize> {
        let maps = maps();
        let i = maps.iter().position(|(a, b, _)| addr >= *a && addr < *b)?;
        let mut start = i;
        while start > 0 && maps[start - 1].1 == maps[start].0 && maps[start - 1].2.is_empty() && maps[start].2.is_empty() {
            start -= 1;
        }
        Some(maps[start].0)
    }

    /// The library holding most table entries (libjvm.so).
    pub unsafe fn jvm_module(entries: &[usize]) -> Option<Module> {
        let maps = maps();
        let mut votes: HashMap<String, (usize, Module)> = HashMap::new();
        for &e in entries {
            if let Some(m) = module_of(&maps, e) {
                votes.entry(m.name.clone()).or_insert((0, m)).0 += 1;
            }
        }
        votes.into_values().max_by_key(|(n, _)| *n).map(|(_, m)| m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none(_: usize) -> Option<usize> {
        None
    }

    #[test]
    fn table_sizes_and_names() {
        assert_eq!(JNI_FUNCTIONS[4], "GetVersion");
        assert_eq!(JNI_FUNCTIONS[234], "IsVirtualThread");
        assert_eq!(JVMTI_FUNCTIONS[46], "Deallocate");
        assert_eq!(JVMTI_FUNCTIONS[77], "GetLoadedClasses");
        assert_eq!(JVMTI_FUNCTIONS[90], "IsMethodObsolete");
        assert_eq!(jni_slots(0x0001_0008), 233);
        assert_eq!(jni_slots(0x000a_0000), 234);
        assert_eq!(jni_slots(0x0015_0000), 235);
        assert_eq!(jvmti_slots(0x3001_0200), 155);
        assert_eq!(jvmti_slots(0x3015_0000), 156);
    }

    #[test]
    fn decodes_hook_jumps() {
        let at = 0x1000_0000usize;
        let mut c = [0x90u8; 16];
        c[0] = 0xE9;
        c[1..5].copy_from_slice(&0x100i32.to_le_bytes());
        assert_eq!(jump_target(&c, at, &none), Some(at + 5 + 0x100));
        c[1..5].copy_from_slice(&(-0x20i32).to_le_bytes());
        assert_eq!(jump_target(&c, at, &none), Some(at + 5 - 0x20));
        let short = [0xEB, 0xFE, 0, 0];
        assert_eq!(jump_target(&short, at, &none), Some(at));
        let mut ind = [0u8; 16];
        ind[..2].copy_from_slice(&[0xFF, 0x25]);
        ind[2..6].copy_from_slice(&0x10i32.to_le_bytes());
        assert_eq!(jump_target(&ind, at, &|p| (p == at + 6 + 0x10).then_some(0xdead_beef)), Some(0xdead_beef));
        assert_eq!(jump_target(&ind, at, &none), Some(0), "unreadable pointer: still a jump");
        let mut movjmp = [0u8; 16];
        movjmp[..2].copy_from_slice(&[0x48, 0xB8]);
        movjmp[2..10].copy_from_slice(&0x7ff6_1234_5678u64.to_le_bytes());
        movjmp[10..12].copy_from_slice(&[0xFF, 0xE0]);
        assert_eq!(jump_target(&movjmp, at, &none), Some(0x7ff6_1234_5678));
        let mut r11 = [0u8; 16];
        r11[..2].copy_from_slice(&[0x49, 0xBB]);
        r11[2..10].copy_from_slice(&0x1122_3344_5566u64.to_le_bytes());
        r11[10..13].copy_from_slice(&[0x41, 0xFF, 0xE3]);
        assert_eq!(jump_target(&r11, at, &none), Some(0x1122_3344_5566));
        let pushret = [0x68, 0x78, 0x56, 0x34, 0x12, 0xC3, 0, 0];
        assert_eq!(jump_target(&pushret, at, &none), Some(0x1234_5678));
        let mut push64 = [0u8; 16];
        push64[..5].copy_from_slice(&[0x68, 0x78, 0x56, 0x34, 0x12]);
        push64[5..9].copy_from_slice(&[0xC7, 0x44, 0x24, 0x04]);
        push64[9..13].copy_from_slice(&0x7ffeu32.to_le_bytes());
        push64[13] = 0xC3;
        assert_eq!(jump_target(&push64, at, &none), Some(0x7ffe_1234_5678));
        let mut cet = [0u8; 16];
        cet[..4].copy_from_slice(&[0xF3, 0x0F, 0x1E, 0xFA]);
        cet[4] = 0xE9;
        cet[5..9].copy_from_slice(&0i32.to_le_bytes());
        assert_eq!(jump_target(&cet, at, &none), Some(at + 4 + 5));
        // ordinary prologues are not jumps
        assert_eq!(jump_target(&[0x55, 0x48, 0x89, 0xE5, 0, 0, 0, 0], at, &none), None);
        assert_eq!(jump_target(&[0x48, 0x89, 0x5C, 0x24, 0x08, 0, 0, 0], at, &none), None);
        assert_eq!(jump_target(&[0x68, 1, 2, 3, 4, 0x90, 0, 0], at, &none), None);
    }

    #[test]
    fn fast_accessors_are_not_hooks() {
        let h = |index: u32, target: u64, module: Option<&str>| InterfaceHook {
            table: "jni".into(),
            index,
            function: JNI_FUNCTIONS[index as usize].into(),
            kind: "table".into(),
            target,
            target_module: module.map(String::from),
        };
        let mut v: Vec<InterfaceHook> = (96..=103).map(|i| h(i, 0x7f00_0000 + (i as u64 - 96) * 0x80, None)).collect();
        v.push(h(77, 0x1234, Some("cheat.dll")));
        let one_region = |_: u64| Some(0x7f00_0000);
        drop_fast_accessors(&mut v, &one_region);
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].index, 77);
        // into another library: still a hook
        let mut v = vec![h(96, 0x5000, Some("cheat.dll"))];
        drop_fast_accessors(&mut v, &one_region);
        assert_eq!(v.len(), 1);
        // in different regions (a cheat's allocation next to the code cache): still hooks
        let mut v = vec![h(96, 0x1000_0000, None), h(97, 0x2000_0000, None)];
        drop_fast_accessors(&mut v, &|a| Some(a & !0xFFF_FFFF));
        assert_eq!(v.len(), 2);
        assert_eq!(JNI_FUNCTIONS[96], "GetBooleanField");
        assert_eq!(JNI_FUNCTIONS[103], "GetDoubleField");
    }

    #[test]
    fn follows_caves_inside_the_module() {
        let m = Module { name: "jvm.dll".into(), ranges: vec![(0x1000, 0x9000)] };
        // 0x2000: jmp short -> 0x2010 ; 0x2010: jmp rel32 -> outside
        let code = |a: usize| -> Option<[u8; 16]> {
            let mut c = [0x90u8; 16];
            match a {
                0x2000 => {
                    c[0] = 0xEB;
                    c[1] = 0x0E;
                }
                0x2010 => {
                    c[0] = 0xE9;
                    c[1..5].copy_from_slice(&(0x10_0000i32).to_le_bytes());
                }
                0x3000 => {
                    c[0] = 0xE9;
                    c[1..5].copy_from_slice(&(0x100i32).to_le_bytes());
                }
                _ => {}
            }
            Some(c)
        };
        assert_eq!(escape(0x2000, &m, &code, &none), Some(0x2010 + 5 + 0x10_0000));
        assert_eq!(escape(0x3000, &m, &code, &none), None, "a jump inside the JVM is not a hook");
        assert_eq!(escape(0x4000, &m, &code, &none), None);
    }
}
