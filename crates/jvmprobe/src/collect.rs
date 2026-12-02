//! Collects a [`JvmProbeReport`] from inside a running JVM.
//!
//! Read-only: classes are enumerated with JVMTI, code sources and loader
//! details are read with plain JNI calls (`getProtectionDomain`,
//! `getCodeSource`, `getLocation`, `getName`, `getParent`), constant pools
//! are copied out with `GetConstantPool` and searched for the server's
//! signatures, Java agents are found by walking the heap for
//! `InstrumentationImpl` instances (only when one is loaded), and thread
//! stacks come from `GetAllStackTraces`. Nothing is redefined, retransformed
//! or suspended.
//!
//! Signs of a cheat that hides inside the game: hooks on the JNI / JVMTI
//! tables (`integrity`), hidden classes that are not lambdas, frames of
//! methods whose class was redefined while running, classes whose jar was
//! deleted after loading, and game classes that call into classes defined
//! from memory.

use std::collections::{HashMap, HashSet};
use std::ptr::null_mut;
use std::time::Instant;

use aho_corasick::AhoCorasick;
use quirk_proto::probe::{
    HiddenClass, HookRef, JvmProbeReport, LoaderInfo, ObsoleteFrame, PackageInfo, ProbeRequest, SignatureHit, ThreadInfo, TransformerInfo,
};

use crate::ffi::*;

pub const PROBE_VERSION: u32 = 2;
const MAX_HIDDEN: usize = 2000;
const MAX_MEMORY_CLASSES: usize = 50_000;
const MAX_HOOK_REFS: usize = 200;
const MAX_OBSOLETE: usize = 100;
/// The hook-reference pass has its own budget.
const HOOK_BUDGET_MS: u128 = 10_000;
const PROBE_TAG: jlong = 0x5152_4b50; // "QRKP"
const CONTEXT: usize = 48;

/// System properties reported with their values (others: names only).
const PROPERTIES: &[&str] = &[
    "java.version",
    "java.vendor",
    "java.runtime.version",
    "java.vm.name",
    "java.vm.vendor",
    "java.vm.version",
    "java.vm.info",
    "java.home",
    "sun.java.command",
    "sun.java.launcher",
    "java.class.path",
    "jdk.module.path",
    "jdk.boot.class.path.append",
    "sun.boot.class.path",
    "java.library.path",
    "user.dir",
    "os.name",
    "os.arch",
    "minecraft.launcher.brand",
    "minecraft.launcher.version",
];

/// Collects the report through the given `JavaVM*`. Never panics across the
/// FFI boundary on its own; callers still wrap it in `catch_unwind`.
///
/// # Safety
/// `vm` must be a valid `JavaVM*` of the current process.
pub unsafe fn collect(vm: RawIface, req: &ProbeRequest) -> JvmProbeReport {
    let start = Instant::now();
    let mut report = JvmProbeReport { probe_version: PROBE_VERSION, ..Default::default() };
    let vm = Vm(vm);
    // A thread already attached (JVMTI Agent_OnAttach) keeps its attachment.
    let (rc, env) = vm.get_env(JNI_VERSION_1_6);
    let (env, attached) = if rc == JNI_OK {
        (env, false)
    } else if rc == JNI_EDETACHED {
        let (rc, env) = vm.attach_daemon(c"quirk-probe");
        if rc != JNI_OK {
            report.error = Some(format!("could not attach to the JVM ({rc})"));
            return report;
        }
        (env, true)
    } else {
        report.error = Some(format!("JNI is not available ({rc})"));
        return report;
    };
    let (mut rc, mut ti) = vm.get_env(JVMTI_VERSION_1_2);
    if rc != JNI_OK {
        (rc, ti) = vm.get_env(JVMTI_VERSION_1_1);
    }
    if rc != JNI_OK || ti.is_null() {
        report.error = Some(format!("JVMTI is not available ({rc})"));
        if attached {
            vm.detach();
        }
        return report;
    }
    let jni = Jni(env);
    let ti = Ti(ti);
    report.timings.push(("attach".into(), start.elapsed().as_millis() as u64));
    if req.check_interfaces {
        let t = Instant::now();
        report.interfaces = crate::integrity::check(vm.0, env, ti.0, jni.version(), ti.version() as u32);
        report.timings.push(("interfaces".into(), t.elapsed().as_millis() as u64));
    }
    let mut c = Collector::new(jni, ti, req, report);
    c.run();
    let mut report = c.finish();
    ti.dispose();
    if attached {
        vm.detach();
    }
    report.timings.push(("total".into(), start.elapsed().as_millis() as u64));
    report
}

struct Methods {
    get_pd: Option<jmethodID>,
    get_cs: Option<jmethodID>,
    get_location: Option<jmethodID>,
    to_string: Option<jmethodID>,
    loader_name: Option<jmethodID>,
    loader_parent: Option<jmethodID>,
}

struct Collector<'a> {
    jni: Jni,
    ti: Ti,
    req: &'a ProbeRequest,
    report: JvmProbeReport,
    caps: Capabilities,
    m: Methods,
    /// Identity hash -> (global ref, loader id).
    loaders: HashMap<jint, Vec<(jobject, u32)>>,
    loader_globals: Vec<jobject>,
    /// Identity hash of a ProtectionDomain -> (global ref, source index).
    domains: HashMap<jint, Vec<(jobject, Option<u32>)>>,
    sources: HashMap<String, u32>,
    packages: HashMap<(String, u32, Option<u32>), usize>,
    platform_loaders: Vec<u32>,
    ac: Option<AhoCorasick>,
    sig_ids: Vec<u32>,
    hits_per_sig: HashMap<u32, u32>,
    instrumentation: jobject,
    started: Instant,
    /// Internal names (`pkg/Name`) of classes defined from memory.
    memory_classes: HashSet<String>,
}

impl<'a> Collector<'a> {
    unsafe fn new(jni: Jni, ti: Ti, req: &'a ProbeRequest, mut report: JvmProbeReport) -> Self {
        report.jvmti_version = ti.version() as u32;
        let wanted = Capabilities::default().with(CAN_TAG_OBJECTS).with(CAN_GET_CONSTANT_POOL).with(CAN_GET_SOURCE_FILE_NAME);
        let caps = ti.potential_capabilities().and(wanted);
        if ti.add_capabilities(&caps) != 0 {
            report.warnings.push("JVMTI capabilities unavailable".into());
        }
        let class_cls = jni.find_class(c"java/lang/Class");
        let pd_cls = jni.find_class(c"java/security/ProtectionDomain");
        let cs_cls = jni.find_class(c"java/security/CodeSource");
        let obj_cls = jni.find_class(c"java/lang/Object");
        let loader_cls = jni.find_class(c"java/lang/ClassLoader");
        let m = Methods {
            get_pd: jni.method(class_cls, c"getProtectionDomain", c"()Ljava/security/ProtectionDomain;"),
            get_cs: jni.method(pd_cls, c"getCodeSource", c"()Ljava/security/CodeSource;"),
            get_location: jni.method(cs_cls, c"getLocation", c"()Ljava/net/URL;"),
            to_string: jni.method(obj_cls, c"toString", c"()Ljava/lang/String;"),
            loader_name: jni.method(loader_cls, c"getName", c"()Ljava/lang/String;"),
            loader_parent: jni.method(loader_cls, c"getParent", c"()Ljava/lang/ClassLoader;"),
        };
        for c in [class_cls, pd_cls, cs_cls, obj_cls, loader_cls] {
            jni.delete_local(c);
        }
        let mut sig_ids = Vec::new();
        let mut patterns = Vec::new();
        for s in &req.signatures {
            if !s.pattern.is_empty() {
                sig_ids.push(s.id);
                patterns.push(s.pattern.clone());
            }
        }
        let ac = if patterns.is_empty() { None } else { AhoCorasick::new(&patterns).ok() };
        report.loaders.push(LoaderInfo { id: 0, ..Default::default() });
        Collector {
            jni,
            ti,
            req,
            report,
            caps,
            m,
            loaders: HashMap::new(),
            loader_globals: vec![null_mut()],
            domains: HashMap::new(),
            sources: HashMap::new(),
            packages: HashMap::new(),
            platform_loaders: Vec::new(),
            ac,
            sig_ids,
            hits_per_sig: HashMap::new(),
            instrumentation: null_mut(),
            started: Instant::now(),
            memory_classes: HashSet::new(),
        }
    }

    unsafe fn run(&mut self) {
        self.properties();
        let t = Instant::now();
        self.classes();
        self.report.timings.push(("classes".into(), t.elapsed().as_millis() as u64));
        if self.req.find_hook_refs && !self.memory_classes.is_empty() && self.caps.has(CAN_GET_CONSTANT_POOL) {
            let t = Instant::now();
            self.hook_refs();
            self.report.timings.push(("hook_refs".into(), t.elapsed().as_millis() as u64));
        }
        let t = Instant::now();
        self.agents();
        self.report.timings.push(("agents".into(), t.elapsed().as_millis() as u64));
        let t = Instant::now();
        self.threads();
        self.report.timings.push(("threads".into(), t.elapsed().as_millis() as u64));
        let t = Instant::now();
        self.loader_details();
        self.report.timings.push(("loaders".into(), t.elapsed().as_millis() as u64));
        self.report.ok = true;
    }

    unsafe fn finish(mut self) -> JvmProbeReport {
        let jni = self.jni;
        for g in self.loader_globals.drain(..) {
            jni.delete_global(g);
        }
        for (_, v) in self.domains.drain() {
            for (g, _) in v {
                jni.delete_global(g);
            }
        }
        jni.delete_global(self.instrumentation);
        let mut sources: Vec<(String, u32)> = self.sources.drain().collect();
        sources.sort_by_key(|(_, i)| *i);
        self.report.sources = sources.into_iter().map(|(s, _)| s).collect();
        // a jar deleted after its classes were loaded (self-cleaning injectors)
        self.report.missing_sources = self
            .report
            .sources
            .iter()
            .enumerate()
            .filter(|(_, s)| file_path_of(s).is_some_and(|p| !p.exists()))
            .map(|(i, _)| i as u32)
            .collect();
        self.report
    }

    fn over_budget(&self) -> bool {
        self.started.elapsed().as_millis() as u64 > self.req.time_budget_ms as u64
    }

    // -- properties -----------------------------------------------------------

    unsafe fn properties(&mut self) {
        let keys = self.ti.property_keys();
        // JVMTI only knows the VM's own properties; the rest (java.version,
        // os.name, ...) come from System.getProperty.
        let jni = self.jni;
        let system = jni.find_class(c"java/lang/System");
        let get_prop = jni.static_method(system, c"getProperty", c"(Ljava/lang/String;)Ljava/lang/String;");
        for k in PROPERTIES {
            let Ok(ck) = std::ffi::CString::new(*k) else {
                continue;
            };
            let mut value = self.ti.property(&ck);
            if value.is_none() {
                if let Some(m) = get_prop {
                    let key = jni.new_string(&ck);
                    let v = jni.call_static_object1(system, m, key);
                    value = jni.string(v);
                    jni.delete_local(v);
                    jni.delete_local(key);
                }
            }
            if let Some(v) = value {
                let v = if *k == "sun.java.command" { redact_command(&v) } else { v };
                self.report.properties.push((k.to_string(), truncate(&v, 4000)));
            }
        }
        jni.delete_local(system);
        // Agent-related properties are reported with values too.
        for k in &keys {
            let low = k.to_ascii_lowercase();
            if (low.contains("agent") || low.contains("inject") || low.contains("bootclasspath")) && !PROPERTIES.contains(&k.as_str()) {
                if let Ok(ck) = std::ffi::CString::new(k.as_str()) {
                    if let Some(v) = self.ti.property(&ck) {
                        self.report.properties.push((k.clone(), truncate(&v, 1000)));
                    }
                }
            }
        }
        self.report.property_keys = keys;
    }

    // -- loaders --------------------------------------------------------------

    /// Stable id for a class loader object (0 = bootstrap).
    unsafe fn loader_id(&mut self, loader: jobject) -> u32 {
        if loader.is_null() {
            return 0;
        }
        let h = self.ti.hash_code(loader);
        if let Some(bucket) = self.loaders.get(&h) {
            for (g, id) in bucket {
                if self.jni.same(*g, loader) {
                    return *id;
                }
            }
        }
        let id = self.report.loaders.len() as u32;
        let g = self.jni.new_global(loader);
        self.loaders.entry(h).or_default().push((g, id));
        self.loader_globals.push(g);
        let cls = self.jni.object_class(loader);
        let class_name = self.ti.class_signature(cls).map(|s| binary_name(&s)).unwrap_or_default();
        self.jni.delete_local(cls);
        if class_name.ends_with("$PlatformClassLoader") || class_name.ends_with("$ExtClassLoader") {
            self.platform_loaders.push(id);
        }
        self.report.loaders.push(LoaderInfo { id, class_name, ..Default::default() });
        id
    }

    unsafe fn loader_details(&mut self) {
        let mut i = 1;
        // getParent can discover more loaders, so iterate by index.
        while i < self.report.loaders.len() {
            let g = self.loader_globals[i];
            if let Some(m) = self.m.loader_name {
                let s = self.jni.call_object(g, m);
                self.report.loaders[i].name = self.jni.string(s);
                self.jni.delete_local(s);
            }
            if let Some(m) = self.m.loader_parent {
                let p = self.jni.call_object(g, m);
                let pid = self.loader_id(p);
                self.report.loaders[i].parent = Some(pid);
                self.jni.delete_local(p);
            }
            let cls = self.jni.object_class(g);
            self.report.loaders[i].source = self.source_of(cls);
            self.jni.delete_local(cls);
            i += 1;
        }
    }

    // -- code sources ---------------------------------------------------------

    unsafe fn intern(&mut self, s: String) -> u32 {
        let n = self.sources.len() as u32;
        *self.sources.entry(s).or_insert(n)
    }

    /// Index of the class's code source location, `None` when it has none.
    unsafe fn source_of(&mut self, cls: jclass) -> Option<u32> {
        let (Some(get_pd), Some(get_cs), Some(get_loc), Some(to_s)) = (self.m.get_pd, self.m.get_cs, self.m.get_location, self.m.to_string)
        else {
            return None;
        };
        let jni = self.jni;
        let pd = jni.call_object(cls, get_pd);
        if pd.is_null() {
            return None;
        }
        let h = self.ti.hash_code(pd);
        if let Some(bucket) = self.domains.get(&h) {
            for (g, src) in bucket {
                if jni.same(*g, pd) {
                    let src = *src;
                    jni.delete_local(pd);
                    return src;
                }
            }
        }
        let cs = jni.call_object(pd, get_cs);
        let mut src = None;
        if !cs.is_null() {
            let url = jni.call_object(cs, get_loc);
            if !url.is_null() {
                let s = jni.call_object(url, to_s);
                if let Some(text) = jni.string(s) {
                    src = Some(self.intern(text));
                }
                jni.delete_local(s);
                jni.delete_local(url);
            }
            jni.delete_local(cs);
        }
        let g = jni.new_global(pd);
        self.domains.entry(h).or_default().push((g, src));
        jni.delete_local(pd);
        src
    }

    // -- classes --------------------------------------------------------------

    unsafe fn classes(&mut self) {
        let (n, arr) = match self.ti.loaded_classes() {
            Ok(x) => x,
            Err(e) => {
                self.report.warnings.push(format!("GetLoadedClasses failed ({e})"));
                return;
            }
        };
        let total = n.max(0) as usize;
        let cap = (self.req.max_classes as usize).min(total);
        if cap < total {
            self.report.truncated = true;
        }
        let scan_cp = self.req.scan_constant_pools && self.ac.is_some() && self.caps.has(CAN_GET_CONSTANT_POOL);
        let mut cp_stopped = false;
        for i in 0..total {
            let cls = *arr.add(i);
            if i < cap {
                if scan_cp && !cp_stopped && i % 256 == 0 && self.over_budget() {
                    cp_stopped = true;
                    self.report.truncated = true;
                    self.report.warnings.push(format!("constant pool scan stopped after {} ms", self.req.time_budget_ms));
                }
                self.class(cls, scan_cp && !cp_stopped);
            }
            self.jni.delete_local(cls);
        }
        self.ti.deallocate(arr);
    }

    unsafe fn class(&mut self, cls: jclass, scan_cp: bool) {
        let status = self.ti.class_status(cls);
        if status & (JVMTI_CLASS_STATUS_ARRAY | JVMTI_CLASS_STATUS_PRIMITIVE) != 0 {
            return;
        }
        let Some(sig) = self.ti.class_signature(cls) else {
            return;
        };
        if !sig.starts_with('L') {
            return;
        }
        self.report.classes_total += 1;
        let internal = &sig[1..sig.len().saturating_sub(1)];
        // Hidden classes (lambdas, method handles): "Lpkg/Name.0x1234;" (JDK 15+)
        // or "pkg/Name$$Lambda$12/0x..." (JDK 8 anonymous classes).
        let hidden = internal.contains('.') || internal.contains("$$Lambda");
        let dotted = internal.replace('/', ".");
        let loader_obj = self.ti.class_loader(cls);
        let loader = self.loader_id(loader_obj);
        self.jni.delete_local(loader_obj);
        if dotted == "sun.instrument.InstrumentationImpl" && self.instrumentation.is_null() {
            self.instrumentation = self.jni.new_global(cls);
            self.report.agents.instrumentation_loaded = true;
        }
        let jdk = (loader == 0 || self.platform_loaders.contains(&loader))
            && self.req.jdk_prefixes.iter().any(|p| dotted.starts_with(p.as_str()));
        let source = if hidden || jdk || loader == 0 { None } else { self.source_of(cls) };
        let (pkg, simple) = if hidden {
            (package_of_hidden(&dotted), String::new())
        } else {
            match dotted.rfind('.') {
                Some(i) => (dotted[..i].to_string(), dotted[i + 1..].to_string()),
                None => (String::new(), dotted.clone()),
            }
        };
        let key = (pkg.clone(), loader, source);
        let idx = match self.packages.get(&key) {
            Some(i) => *i,
            None => {
                self.report.packages.push(PackageInfo { name: pkg, loader, source, ..Default::default() });
                self.packages.insert(key, self.report.packages.len() - 1);
                self.report.packages.len() - 1
            }
        };
        let generated = self.req.generated_markers.iter().any(|m| dotted.contains(m.as_str()));
        if hidden {
            self.report.packages[idx].hidden += 1;
            if !generated && !jdk && self.report.hidden_classes.len() < MAX_HIDDEN {
                self.report.hidden_classes.push(HiddenClass { name: dotted.clone(), loader });
            }
        } else {
            self.report.packages[idx].classes.push(simple);
            if source.is_none() && loader != 0 && !jdk && !generated && self.memory_classes.len() < MAX_MEMORY_CLASSES {
                self.memory_classes.insert(internal.to_string());
            }
        }
        if let Some(l) = self.report.loaders.get_mut(loader as usize) {
            l.classes += 1;
        }
        if scan_cp && !jdk {
            self.scan_constant_pool(cls, &dotted, loader, source);
        }
    }

    unsafe fn scan_constant_pool(&mut self, cls: jclass, name: &str, loader: u32, source: Option<u32>) {
        let Ok((p, len)) = self.ti.constant_pool(cls) else {
            return;
        };
        self.report.classes_scanned += 1;
        if p.is_null() || len == 0 {
            self.ti.deallocate(p);
            return;
        }
        let bytes = std::slice::from_raw_parts(p, len);
        let mut seen: Vec<u32> = Vec::new();
        if let Some(ac) = &self.ac {
            for m in ac.find_iter(bytes) {
                let id = self.sig_ids[m.pattern().as_usize()];
                if seen.contains(&id) {
                    continue;
                }
                seen.push(id);
                let n = self.hits_per_sig.entry(id).or_insert(0);
                if *n >= self.req.max_hits_per_signature {
                    continue;
                }
                *n += 1;
                self.report.hits.push(SignatureHit {
                    signature: id,
                    class: name.to_string(),
                    loader,
                    source,
                    context: printable_context(bytes, m.start(), m.end()),
                });
            }
        }
        self.ti.deallocate(p);
    }

    // -- hooks into game code -------------------------------------------------

    /// Game classes whose constant pool names a class defined from memory:
    /// a cheat that patched calls to its own code into the game.
    unsafe fn hook_refs(&mut self) {
        let mut names: Vec<&String> = self.memory_classes.iter().collect();
        names.sort();
        let patterns: Vec<Vec<u8>> = names
            .iter()
            .filter(|n| n.len() <= 0xFFFF)
            .map(|n| {
                // exact CONSTANT_Utf8 entry: tag 1, big-endian length, bytes
                let mut p = vec![1u8, (n.len() >> 8) as u8, n.len() as u8];
                p.extend_from_slice(n.as_bytes());
                p
            })
            .collect();
        let targets: Vec<String> = names.iter().map(|n| n.replace('/', ".")).collect();
        let Ok(ac) = AhoCorasick::new(&patterns) else {
            return;
        };
        let (n, arr) = match self.ti.loaded_classes() {
            Ok(x) => x,
            Err(_) => return,
        };
        let started = Instant::now();
        let mut per_target: HashMap<usize, u32> = HashMap::new();
        for i in 0..n.max(0) as usize {
            let cls = *arr.add(i);
            if self.report.hook_refs.len() < MAX_HOOK_REFS && started.elapsed().as_millis() < HOOK_BUDGET_MS {
                self.hook_class(cls, &ac, &targets, &mut per_target);
            }
            self.jni.delete_local(cls);
        }
        self.ti.deallocate(arr);
        if started.elapsed().as_millis() >= HOOK_BUDGET_MS {
            self.report.truncated = true;
            self.report.warnings.push("hook reference scan stopped at its time budget".into());
        }
    }

    unsafe fn hook_class(&mut self, cls: jclass, ac: &AhoCorasick, targets: &[String], per_target: &mut HashMap<usize, u32>) {
        if self.ti.class_status(cls) & (JVMTI_CLASS_STATUS_ARRAY | JVMTI_CLASS_STATUS_PRIMITIVE) != 0 {
            return;
        }
        let Some(sig) = self.ti.class_signature(cls) else {
            return;
        };
        let Some(internal) = sig.strip_prefix('L').and_then(|s| s.strip_suffix(';')) else {
            return;
        };
        if internal.contains('.') || self.memory_classes.contains(internal) {
            return; // hidden, or itself defined from memory
        }
        let dotted = internal.replace('/', ".");
        let game = self.req.game_prefixes.iter().any(|p| if p.is_empty() { !dotted.contains('.') } else { dotted.starts_with(p.as_str()) });
        if !game {
            return;
        }
        let loader_obj = self.ti.class_loader(cls);
        let loader = self.loader_id(loader_obj);
        self.jni.delete_local(loader_obj);
        if loader == 0 {
            return;
        }
        let Ok((p, len)) = self.ti.constant_pool(cls) else {
            return;
        };
        if p.is_null() || len == 0 {
            self.ti.deallocate(p);
            return;
        }
        let bytes = std::slice::from_raw_parts(p, len);
        let mut found: Vec<usize> = ac.find_iter(bytes).map(|m| m.pattern().as_usize()).collect();
        self.ti.deallocate(p);
        found.sort_unstable();
        found.dedup();
        if found.is_empty() {
            return;
        }
        let source = self.source_of(cls);
        for t in found {
            let n = per_target.entry(t).or_insert(0);
            if *n >= 5 || self.report.hook_refs.len() >= MAX_HOOK_REFS {
                continue;
            }
            *n += 1;
            self.report.hook_refs.push(HookRef { class: dotted.clone(), loader, source, target: targets[t].clone() });
        }
    }

    // -- Java agents ----------------------------------------------------------

    unsafe fn agents(&mut self) {
        if self.instrumentation.is_null() {
            return;
        }
        if !self.req.inspect_agents {
            return;
        }
        if !self.caps.has(CAN_TAG_OBJECTS) {
            self.report.agents.error = Some("object tagging unavailable".into());
            return;
        }
        unsafe extern "system" fn tag_it(_ct: jlong, _size: jlong, tag: *mut jlong, _len: jint, _ud: *mut std::ffi::c_void) -> jint {
            if !tag.is_null() {
                *tag = PROBE_TAG;
            }
            0
        }
        let cb = HeapCallbacks { heap_iteration: Some(tag_it), rest: [0; 15] };
        let rc = self.ti.iterate_heap(self.instrumentation, &cb);
        if rc != 0 {
            self.report.agents.error = Some(format!("heap walk failed ({rc})"));
            return;
        }
        let Ok((n, objs)) = self.ti.objects_with_tag(PROBE_TAG) else {
            self.report.agents.error = Some("tagged objects unavailable".into());
            return;
        };
        let jni = self.jni;
        self.report.agents.instances = n.max(0) as u32;
        let mut out: Vec<TransformerInfo> = Vec::new();
        for i in 0..n.max(0) as usize {
            let inst = *objs.add(i);
            let icls = jni.object_class(inst);
            for (field, retransform) in [("mTransformerManager", false), ("mRetransfomableTransformerManager", true)] {
                let Ok(fname) = std::ffi::CString::new(field) else {
                    continue;
                };
                let Some(fid) = jni.field(icls, &fname, c"Lsun/instrument/TransformerManager;") else {
                    continue;
                };
                let mgr = jni.get_object_field(inst, fid);
                if mgr.is_null() {
                    continue;
                }
                let mcls = jni.object_class(mgr);
                if let Some(lid) = jni.field(mcls, c"mTransformerList", c"[Lsun/instrument/TransformerManager$TransformerInfo;") {
                    let list = jni.get_object_field(mgr, lid);
                    if !list.is_null() {
                        for k in 0..jni.array_len(list).max(0) {
                            let info = jni.array_get(list, k);
                            if info.is_null() {
                                continue;
                            }
                            let icls2 = jni.object_class(info);
                            if let Some(tid) = jni.field(icls2, c"mTransformer", c"Ljava/lang/instrument/ClassFileTransformer;") {
                                let t = jni.get_object_field(info, tid);
                                if !t.is_null() {
                                    out.push(self.transformer(t, retransform));
                                    jni.delete_local(t);
                                }
                            }
                            jni.delete_local(icls2);
                            jni.delete_local(info);
                        }
                        jni.delete_local(list);
                    }
                }
                jni.delete_local(mcls);
                jni.delete_local(mgr);
            }
            jni.delete_local(icls);
            jni.delete_local(inst);
        }
        self.ti.deallocate(objs);
        self.report.agents.transformers = out;
    }

    unsafe fn transformer(&mut self, t: jobject, retransform: bool) -> TransformerInfo {
        let cls = self.jni.object_class(t);
        let class = self.ti.class_signature(cls).map(|s| binary_name(&s)).unwrap_or_default();
        let lo = self.ti.class_loader(cls);
        let loader = self.loader_id(lo);
        self.jni.delete_local(lo);
        let source = self.source_of(cls);
        self.jni.delete_local(cls);
        TransformerInfo { class, loader, source, can_retransform: retransform }
    }

    // -- threads --------------------------------------------------------------

    unsafe fn threads(&mut self) {
        let jni = self.jni;
        if !jni.push_frame(64) {
            return;
        }
        let depth = self.req.stack_depth.clamp(1, 256) as jint;
        let (infos, n) = match self.ti.all_stack_traces(depth) {
            Ok(x) => x,
            Err(e) => {
                self.report.warnings.push(format!("GetAllStackTraces failed ({e})"));
                jni.pop_frame();
                return;
            }
        };
        let mut names: HashMap<usize, String> = HashMap::new();
        let mut obsolete: HashMap<usize, bool> = HashMap::new();
        for i in 0..(n.max(0) as usize).min(self.req.max_threads as usize) {
            let si = &*infos.add(i);
            let mut t = ThreadInfo { state: si.state, ..Default::default() };
            if let Some(info) = self.ti.thread_info(si.thread) {
                t.name = self.ti.take_string(info.name);
                t.priority = info.priority;
                t.daemon = info.is_daemon != 0;
                t.group = self.ti.thread_group_name(info.thread_group);
                if !info.context_class_loader.is_null() {
                    t.context_loader = Some(self.loader_id(info.context_class_loader));
                }
                jni.delete_local(info.thread_group);
                jni.delete_local(info.context_class_loader);
            }
            for f in 0..si.frame_count.max(0) as usize {
                let m = (*si.frame_buffer.add(f)).method;
                let key = m as usize;
                let old = *obsolete.entry(key).or_insert_with(|| self.ti.is_method_obsolete(m));
                if old && self.report.obsolete_frames.len() < MAX_OBSOLETE {
                    let method = match names.get(&key) {
                        Some(s) => s.clone(),
                        None => {
                            let cls = self.ti.method_class(m);
                            let cname = self.ti.class_signature(cls).map(|s| binary_name(&s)).unwrap_or_default();
                            jni.delete_local(cls);
                            format!("{cname}.{}", self.ti.method_name(m).unwrap_or_default())
                        }
                    };
                    self.report.obsolete_frames.push(ObsoleteFrame { thread: t.name.clone(), method });
                }
                if let Some(s) = names.get(&key) {
                    t.frames.push(s.clone());
                    continue;
                }
                let cls = self.ti.method_class(m);
                let cname = self.ti.class_signature(cls).map(|s| binary_name(&s)).unwrap_or_default();
                jni.delete_local(cls);
                let mname = self.ti.method_name(m).unwrap_or_default();
                let s = format!("{cname}.{mname}");
                names.insert(key, s.clone());
                t.frames.push(s);
            }
            self.report.threads.push(t);
        }
        self.ti.deallocate(infos);
        jni.pop_frame();
    }
}

/// `Lnet/foo/Bar;` -> `net.foo.Bar`.
pub fn binary_name(sig: &str) -> String {
    let s = sig.strip_prefix('L').and_then(|s| s.strip_suffix(';')).unwrap_or(sig);
    s.replace('/', ".")
}

fn package_of_hidden(dotted: &str) -> String {
    // "pkg.Name.0x1234" (hidden) -> "pkg"; JDK 8 "pkg.Name$$Lambda$1.0x" likewise.
    let base = dotted.split("$$Lambda").next().unwrap_or(dotted);
    let base = match base.find(".0x") {
        Some(i) => &base[..i],
        None => base,
    };
    match base.rfind('.') {
        Some(i) => base[..i].to_string(),
        None => String::new(),
    }
}

/// Local file behind a code source URL (`file:/C:/x/a.jar`,
/// `jar:file:/C:/x/a.jar!/`), percent-decoded. Other schemes: `None`.
pub fn file_path_of(url: &str) -> Option<std::path::PathBuf> {
    let mut u = url.strip_prefix("jar:").unwrap_or(url);
    if let Some(i) = u.find("!/") {
        u = &u[..i];
    }
    let rest = u.strip_prefix("file:")?;
    let rest = rest.trim_start_matches('/');
    let bytes = rest.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(b) = u8::from_str_radix(std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?, 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    let path = String::from_utf8(out).ok()?;
    let windows_drive = path.len() >= 2 && path.as_bytes()[1] == b':';
    let path = if windows_drive { path } else { format!("/{path}") };
    if path.trim_matches('/').is_empty() {
        return None;
    }
    Some(std::path::PathBuf::from(path))
}

fn truncate(s: &str, n: usize) -> String {
    if s.len() <= n {
        return s.to_string();
    }
    let mut end = n;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// Hides launcher secrets in `sun.java.command` (`--accessToken <token>`).
pub fn redact_command(cmd: &str) -> String {
    let mut out = Vec::new();
    let mut hide = false;
    for part in cmd.split(' ') {
        if hide {
            out.push("<hidden>");
            hide = false;
            continue;
        }
        let low = part.to_ascii_lowercase();
        hide = low == "--accesstoken" || low == "--session" || low == "--clientid" || low == "--xuid";
        out.push(part);
    }
    out.join(" ")
}

/// Printable ASCII around a match (a constant pool's UTF-8 entries are
/// separated by tags and lengths, which this stops at).
pub fn printable_context(bytes: &[u8], start: usize, end: usize) -> String {
    let printable = |b: u8| (0x20..0x7f).contains(&b);
    let mut s = start;
    while s > 0 && start - s < CONTEXT && printable(bytes[s - 1]) {
        s -= 1;
    }
    let mut e = end;
    while e < bytes.len() && e - end < CONTEXT && printable(bytes[e]) {
        e += 1;
    }
    String::from_utf8_lossy(&bytes[s..e]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(binary_name("Lnet/foo/Bar;"), "net.foo.Bar");
        assert_eq!(binary_name("Lnet/foo/Bar$Inner;"), "net.foo.Bar$Inner");
        assert_eq!(package_of_hidden("net.foo.Bar$$Lambda.0x0000000801001000"), "net.foo");
        assert_eq!(package_of_hidden("java.lang.invoke.LambdaForm$MH.0x0000000801002400"), "java.lang.invoke");
        assert_eq!(package_of_hidden("Main$$Lambda$1.0x1"), "");
    }

    #[test]
    fn code_source_paths() {
        assert_eq!(file_path_of("file:/C:/Users/Bob/a%20b.jar").unwrap(), std::path::PathBuf::from("C:/Users/Bob/a b.jar"));
        assert_eq!(file_path_of("jar:file:/C:/x/mod.jar!/").unwrap(), std::path::PathBuf::from("C:/x/mod.jar"));
        assert_eq!(file_path_of("file:///tmp/x.jar").unwrap(), std::path::PathBuf::from("/tmp/x.jar"));
        assert_eq!(file_path_of("file:/C:/Users/%D0%98%D0%B2%D0%B0%D0%BD/x.jar").unwrap(), std::path::PathBuf::from("C:/Users/Иван/x.jar"));
        assert!(file_path_of("union:/C:/x.jar%23123!/").is_none());
        assert!(file_path_of("jrt:/java.base").is_none());
    }

    #[test]
    fn redaction() {
        assert_eq!(
            redact_command("net.minecraft.client.main.Main --username Steve --accessToken abc.def --version 1.20.1"),
            "net.minecraft.client.main.Main --username Steve --accessToken <hidden> --version 1.20.1"
        );
    }

    #[test]
    fn context() {
        let cp = b"\x01\x00\x0bhello world\x01\x00\x10net/wurstclient/x";
        let pos = cp.windows(6).position(|w| w == b"wurstc").unwrap();
        assert_eq!(printable_context(cp, pos, pos + 6), "net/wurstclient/x");
        assert_eq!(truncate("abcdef", 3), "abc…");
    }
}
