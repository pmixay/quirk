//! Runs the probe inside a real JVM (`jcmd <pid> JVMTI.agent_load`) and checks
//! the report. Skipped when no JDK (javac, jar, jcmd) is installed. Not run on
//! Windows, where the probe is injected by the agent instead.

#![cfg(not(windows))]

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use quirk_proto::msg::ByteSig;
use quirk_proto::probe::{JvmProbeReport, ProbeRequest};

fn tool(name: &str) -> Option<PathBuf> {
    if let Ok(home) = std::env::var("JAVA_HOME") {
        let p = Path::new(&home).join("bin").join(name);
        if p.exists() {
            return Some(p);
        }
    }
    let out = Command::new("sh").arg("-c").arg(format!("command -v {name}")).output().ok()?;
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (!s.is_empty()).then(|| PathBuf::from(s))
}

fn run(cmd: &mut Command) {
    let st = cmd.status().expect("spawn");
    assert!(st.success(), "{cmd:?} failed");
}

/// The newest probe library under the target directory: `cargo test` builds
/// it next to the test binary, `cargo build` into `target/<profile>`, and the
/// exact folders depend on the cargo version's build-dir layout.
fn library() -> PathBuf {
    let name = if cfg!(target_os = "macos") { "libquirk_jvmprobe.dylib" } else { "libquirk_jvmprobe.so" };
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).parent().unwrap().to_path_buf();
    let mut best: Option<(std::time::SystemTime, PathBuf)> = None;
    let mut stack = vec![target];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let p = e.path();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                if p.file_name().is_some_and(|n| n != "tmp" && n != "incremental" && n != "doc") {
                    stack.push(p);
                }
            } else if p.file_name().is_some_and(|n| n == name) {
                let t = e.metadata().and_then(|m| m.modified()).unwrap_or(std::time::UNIX_EPOCH);
                if best.as_ref().is_none_or(|(bt, _)| t > *bt) {
                    best = Some((t, p));
                }
            }
        }
    }
    best.map(|(_, p)| p).unwrap_or_else(|| PathBuf::from(name))
}

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn probe_inside_a_real_jvm() {
    let (Some(javac), Some(jar), Some(jcmd), Some(java)) = (tool("javac"), tool("jar"), tool("jcmd"), tool("java")) else {
        eprintln!("no JDK found, skipping");
        return;
    };
    let lib = library();
    assert!(lib.exists(), "probe library not built at {}", lib.display());
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/java");
    let tmp = std::env::temp_dir().join(format!("quirk-probe-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();
    let javas = |dir: &str| -> Vec<PathBuf> {
        std::fs::read_dir(src.join(dir))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "java"))
            .collect()
    };
    for (dir, out) in [("cheat", "cheat"), ("legit", "legit"), ("agent", "agent"), ("main", "main"), ("redef", "redef")] {
        std::fs::create_dir_all(tmp.join(out)).unwrap(); // javac 8 does not create -d
        run(Command::new(&javac).arg("-d").arg(tmp.join(out)).args(javas(dir)));
    }
    run(Command::new(&jar).arg("cf").arg(tmp.join("legit.jar")).arg("-C").arg(tmp.join("legit")).arg("."));
    run(Command::new(&jar)
        .arg("cfm")
        .arg(tmp.join("agent.jar"))
        .arg(src.join("agent/MANIFEST.MF"))
        .arg("-C")
        .arg(tmp.join("agent"))
        .arg("."));
    std::fs::copy(tmp.join("legit.jar"), tmp.join("gone.jar")).unwrap();

    let mut child = Command::new(&java)
        .arg(format!("-javaagent:{}", tmp.join("agent.jar").display()))
        .arg("-cp")
        .arg(tmp.join("main"))
        .arg("quirktest.ProbeTarget")
        .arg(tmp.join("cheat"))
        .arg(tmp.join("legit.jar"))
        .arg(tmp.join("redef"))
        .arg(tmp.join("gone.jar"))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let pid = child.id();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let _guard = Kill(child);
    assert_eq!(lines.next().unwrap().unwrap().trim(), "READY");

    let req = ProbeRequest {
        signatures: vec![
            ByteSig { id: 1, pattern: b"net/ccbluex/liquidbounce".to_vec() },
            ByteSig { id: 2, pattern: b"LiquidBounce b".to_vec() },
            ByteSig { id: 3, pattern: b"never-present-signature".to_vec() },
        ],
        jdk_prefixes: ["java.", "javax.", "jdk.", "sun.", "com.sun."].iter().map(|s| s.to_string()).collect(),
        generated_markers: ["$$Lambda", "LambdaForm$", "java.lang.invoke."].iter().map(|s| s.to_string()).collect(),
        game_prefixes: vec!["quirktest.game.".to_string()],
        ..serde_json::from_str("{}").unwrap()
    };
    let req_path = tmp.join("request.json");
    std::fs::write(&req_path, serde_json::to_vec(&req).unwrap()).unwrap();
    let t = Instant::now();
    run(Command::new(&jcmd).arg(pid.to_string()).arg("JVMTI.agent_load").arg(&lib).arg(&req_path).stdout(Stdio::null()));
    let out_path = tmp.join("request.json.out");
    while !out_path.exists() && t.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_millis(100));
    }
    let raw = std::fs::read(&out_path).expect("probe report");
    if let Ok(dir) = std::env::var("QUIRK_PROBE_REPORT_DIR") {
        let _ = std::fs::write(Path::new(&dir).join("jvm_probe_report.json"), &raw);
    }
    let r: JvmProbeReport = serde_json::from_slice(&raw).unwrap();
    assert!(r.ok, "{:?}", r.error);
    assert!(r.classes_total > 300, "{} classes", r.classes_total);
    let prop = |k: &str| r.properties.iter().find(|(key, _)| key == k).map(|(_, v)| v.clone());
    assert!(prop("java.version").is_some());
    assert!(prop("sun.java.command").unwrap().contains("quirktest.ProbeTarget"));

    // The cheat classes: defined from memory (no code source) by an unknown loader.
    let cheat = r.packages.iter().find(|p| p.name == "net.ccbluex.liquidbounce.features.module.modules.combat").expect("cheat package");
    assert_eq!(cheat.source, None);
    let mut classes = cheat.classes.clone();
    classes.sort();
    assert_eq!(classes, ["AutoClicker", "ClickGui", "KillAura"]);
    let loader = &r.loaders[cheat.loader as usize];
    assert_eq!(loader.class_name, "quirktest.ProbeTarget$InjectLoader");
    assert!(loader.source.is_some(), "the loader class itself comes from the main classpath");

    // The legit jar: a code source pointing at legit.jar.
    let legit = r
        .packages
        .iter()
        .find(|p| p.name == "com.example.legit" && p.source.is_some_and(|s| r.sources[s as usize].ends_with("legit.jar")))
        .expect("legit package with a code source pointing at legit.jar");
    assert_eq!(r.loaders[legit.loader as usize].class_name, "java.net.URLClassLoader");

    // Lambdas are hidden classes: counted, never listed as classes without a source.
    let main_pkg: Vec<_> = r.packages.iter().filter(|p| p.name == "quirktest").collect();
    assert!(main_pkg.iter().any(|p| p.hidden > 0), "lambda counted");
    assert!(main_pkg.iter().all(|p| p.classes.iter().all(|c| !c.contains("Lambda"))));

    // Constant-pool signatures, attributed to the cheat classes only.
    let hits: Vec<_> = r.hits.iter().filter(|h| h.signature == 1).collect();
    // (and to the stand-in for a patched game class, whose constant pool names one)
    assert!(hits.iter().all(|h| h.class.starts_with("net.ccbluex.liquidbounce") || h.class == "quirktest.game.Hooked"), "{hits:?}");
    assert!(r.hits.iter().any(|h| h.signature == 2 && h.class.ends_with("KillAura") && h.context.contains("LiquidBounce b100 KillAura")));
    assert!(!r.hits.iter().any(|h| h.signature == 3));
    assert!(r.classes_scanned > 0 && r.classes_scanned < r.classes_total, "JDK classes are not scanned");

    // The Java agent and its transformer.
    assert!(r.agents.instrumentation_loaded);
    assert!(r.agents.instances >= 1, "{:?}", r.agents);
    let tr = r.agents.transformers.iter().find(|t| t.class == "quirktest.agent.TestAgent$TestTransformer").expect("transformer");
    assert!(tr.can_retransform);
    assert!(r.sources[tr.source.unwrap() as usize].ends_with("agent.jar"));

    // The thread running cheat code.
    let th = r.threads.iter().find(|t| t.name == "cheat-thread").expect("cheat thread");
    assert!(th.frames.iter().any(|f| f == "net.ccbluex.liquidbounce.features.module.modules.combat.KillAura.run"), "{:?}", th.frames);
    assert!(r.threads.iter().any(|t| t.name == "main"));

    // The JVM's own interfaces are intact.
    let ifc = &r.interfaces;
    assert!(ifc.checked, "{:?}", ifc.error);
    assert!(ifc.jvm_module.contains("jvm"), "{}", ifc.jvm_module);
    assert!(ifc.hooks.is_empty(), "{:?}", ifc.hooks);
    assert!((233..=235).contains(&ifc.jni_entries) && ifc.jvmti_entries >= 155);

    // A game class naming a class defined from memory.
    assert!(
        r.hook_refs
            .iter()
            .any(|h| h.class == "quirktest.game.Hooked" && h.target == "net.ccbluex.liquidbounce.features.module.modules.combat.KillAura"),
        "{:?}",
        r.hook_refs
    );
    // A class redefined while running.
    assert!(
        r.obsolete_frames.iter().any(|f| f.thread == "looper-thread" && f.method == "quirktest.Looper.spin"),
        "{:?}",
        r.obsolete_frames
    );
    // A jar deleted after loading.
    assert!(r.missing_sources.iter().any(|&i| r.sources[i as usize].ends_with("gone.jar")), "{:?} {:?}", r.missing_sources, r.sources);
    assert!(!r.missing_sources.iter().any(|&i| r.sources[i as usize].ends_with("legit.jar")));
    // Hidden classes: lambdas are only counted, others are listed (Java 15+).
    assert!(r.hidden_classes.iter().all(|c| !c.name.contains("$$Lambda")), "{:?}", r.hidden_classes);
    let major: u32 = prop("java.version").unwrap().split(['.', '-', '+']).next().unwrap().parse().unwrap_or(0);
    if major >= 15 {
        assert!(r.hidden_classes.iter().any(|c| c.name.starts_with("quirktest.Ghost")), "{:?}", r.hidden_classes);
    }
    eprintln!("probe timings: {:?}, classes {}, scanned {}", r.timings, r.classes_total, r.classes_scanned);
    let _ = std::fs::remove_dir_all(&tmp);
}
