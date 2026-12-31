use std::process::Command;

fn client() -> Command {
    Command::new(env!("CARGO_BIN_EXE_inode-rs"))
}

#[test]
fn help_lists_only_standalone_commands() {
    let help = client().arg("--help").output().unwrap();
    assert!(help.status.success() && help.stderr.is_empty());
    let text = String::from_utf8(help.stdout).unwrap();
    let commands: Vec<_> = text
        .lines()
        .skip(1)
        .filter_map(|line| line.split_whitespace().next())
        .map(|word| word.trim_end_matches(','))
        .collect();
    assert_eq!(commands, ["watch", "self-test", "--version", "--help"]);
    let version = client().arg("-V").output().unwrap();
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8_lossy(&version.stdout).trim(),
        concat!("inode-rs ", env!("CARGO_PKG_VERSION"))
    );
    #[cfg(target_os = "macos")]
    {
        let service_version = client().arg("--service-version").output().unwrap();
        assert!(service_version.status.success());
        assert_eq!(
            String::from_utf8_lossy(&service_version.stdout).trim(),
            format!(
                "inode-helper {}",
                inode_client_rust::device_helper::DAEMON_SERVICE_VERSION
            )
        );
    }
}

#[test]
fn no_echo_of_unknown_arguments_or_paths() {
    for args in [
        ["unknown", "sensitive-example"],
        ["self-test", "/nonexistent/sensitive-example"],
        ["watch", "sensitive-example"],
        ["watch", "3601"],
        ["watch", "0"],
    ] {
        let result = client().args(args).output().unwrap();
        assert!(!result.status.success());
        for output in [result.stdout, result.stderr] {
            assert!(!String::from_utf8_lossy(&output).contains("sensitive-example"));
        }
    }
}

#[test]
fn offline_check_has_no_dependency_on_an_installation() {
    let result = client().arg("self-test").output().unwrap();
    assert!(result.status.success());
    assert!(String::from_utf8_lossy(&result.stdout).contains("NET_EXTEND"));
}
