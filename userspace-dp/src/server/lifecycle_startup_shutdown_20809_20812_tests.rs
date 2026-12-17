//! Regression tests for #20809 (parse & validate CLI args before mutating
//! host-global socket-buffer sysctls) and #20812 (always run guarded stale
//! runtime socket cleanup on shutdown even when final state persistence fails).

use super::{
    SOCKBUF_TARGET, finalize_shutdown_state_and_sockets, parse_and_validate_then_tune_sockbufs,
    parse_args_from,
};
use std::os::unix::net::UnixListener;

#[test]
fn rejected_startup_leaves_sockbuf_tunables_untouched_20809() {
    let dir = std::env::temp_dir().join(format!(
        "xpf-sockbuf-order-20809-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let files: Vec<_> = ["rmem_default", "rmem_max", "wmem_default", "wmem_max"]
        .into_iter()
        .map(|name| {
            let p = dir.join(name);
            std::fs::write(&p, "212992\n").unwrap();
            p
        })
        .collect();
    let path_strs: Vec<String> = files
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let path_refs: Vec<&str> = path_strs.iter().map(String::as_str).collect();

    // 1. Invalid --ring-entries fails before touching any sysctl file.
    let err = parse_and_validate_then_tune_sockbufs(
        || {
            parse_args_from([
                "--control-socket",
                "/tmp/a.sock",
                "--state-file",
                "/tmp/a.json",
                "--ring-entries",
                "17",
            ])
        },
        &path_refs,
    )
    .unwrap_err();
    assert!(err.contains("out of range"), "got: {err}");
    for f in &files {
        assert_eq!(std::fs::read_to_string(f).unwrap().trim(), "212992");
    }

    // 2. Conflicting control-socket and state-file fails before touching any sysctl file.
    let err = parse_and_validate_then_tune_sockbufs(
        || {
            parse_args_from([
                "--control-socket",
                "/tmp/same.sock",
                "--state-file",
                "/tmp/same.sock",
            ])
        },
        &path_refs,
    )
    .unwrap_err();
    assert!(
        err.contains("collide") || err.contains("same") || err.contains("socket"),
        "got: {err}"
    );
    for f in &files {
        assert_eq!(std::fs::read_to_string(f).unwrap().trim(), "212992");
    }

    // 3. Valid startup raises smaller values and preserves already-higher values.
    let high_val = (SOCKBUF_TARGET + 1024).to_string();
    std::fs::write(&files[3], format!("{high_val}\n")).unwrap();
    parse_and_validate_then_tune_sockbufs(
        || {
            parse_args_from([
                "--control-socket",
                "/tmp/ok.sock",
                "--state-file",
                "/tmp/ok.json",
                "--ring-entries",
                "1024",
            ])
        },
        &path_refs,
    )
    .expect("valid args must succeed");
    for f in &files[..3] {
        assert_eq!(
            std::fs::read_to_string(f).unwrap().trim(),
            SOCKBUF_TARGET.to_string()
        );
    }
    assert_eq!(
        std::fs::read_to_string(&files[3]).unwrap().trim(),
        high_val,
        "raise-only tuning must never lower a higher value"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn shutdown_cleans_all_sockets_even_on_final_write_error_20812() {
    let dir = std::env::temp_dir().join(format!(
        "xpf-shutdown-cleanup-20812-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let paths: Vec<_> = ["reinject-sub.sock", "reinject-cmp.sock", "ctrl.sock", "sess.sock"]
        .into_iter()
        .map(|n| dir.join(n))
        .collect();
    let path_strs: Vec<String> = paths
        .iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    let listeners: Vec<_> = paths.iter().map(|p| UnixListener::bind(p).unwrap()).collect();
    drop(listeners);

    // 1. Terminal persistence failure: all 4 sockets are cleaned AND original error returned.
    let res = finalize_shutdown_state_and_sockets(
        Err("simulated terminal fsync failure".to_string()),
        &[
            ("reinject submit", &path_strs[0]),
            ("reinject complete", &path_strs[1]),
            ("control", &path_strs[2]),
            ("session", &path_strs[3]),
        ],
        false,
    );
    let err = res.unwrap_err();
    assert!(err.contains("simulated terminal fsync failure"), "got: {err}");
    for p in &paths {
        assert!(
            !p.exists(),
            "socket {} must be unlinked despite write failure",
            p.display()
        );
    }

    // 2. Quarantined shutdown with a write error must not mask quarantine and still unlinks.
    let _l = UnixListener::bind(&paths[0]).unwrap();
    drop(_l);
    // Place a regular file at paths[1] to verify non-socket preservation (#2974).
    std::fs::write(&paths[1], b"keep-me").unwrap();
    let res_q = finalize_shutdown_state_and_sockets(
        Err("disk full".to_string()),
        &[
            ("reinject submit", &path_strs[0]),
            ("reinject complete", &path_strs[1]),
        ],
        true,
    );
    let q_err = res_q.unwrap_err();
    assert!(q_err.contains("quarantined"), "got: {q_err}");
    assert!(!paths[0].exists(), "owned socket must be removed");
    assert!(paths[1].exists(), "non-socket regular file must be preserved");
    assert_eq!(std::fs::read(&paths[1]).unwrap(), b"keep-me");

    // 3. Clean success control.
    let _l2 = UnixListener::bind(&paths[2]).unwrap();
    drop(_l2);
    finalize_shutdown_state_and_sockets(Ok(()), &[("control", &path_strs[2])], false)
        .expect("clean shutdown must succeed");
    assert!(!paths[2].exists());
    let _ = std::fs::remove_dir_all(&dir);
}
