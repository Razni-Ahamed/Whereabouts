//! Live tests: blocking one Windows service that runs in svchost.
//!
//! They need administrator rights and the internet, change this computer's
//! time settings, and block real Windows services for a moment. They run
//! only on GitHub's throwaway machines: without `GITHUB_ACTIONS` set they do
//! nothing but say so. Everything is in the separate test scope.

use std::net::{IpAddr, ToSocketAddrs};
use std::process::Command;
use std::time::{Duration, Instant};

use whereabouts_win_capture::service::service_sid;
use whereabouts_win_firewall::{Block, Firewall};

const TIME_SERVER: &str = "time.windows.com";

/// Removes the test scope when a test ends, even on a failed assertion.
struct Cleanup;

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Ok(firewall) = Firewall::open_for_tests() {
            let _ = firewall.uninstall();
        }
    }
}

/// Whether this is one of GitHub's machines.
fn on_github() -> bool {
    let yes = std::env::var_os("GITHUB_ACTIONS").is_some();
    if !yes {
        println!("skipped: these tests run only on GitHub's machines");
    }
    yes
}

/// Runs a program and returns whether it succeeded, and all it printed.
fn run(program: &str, args: &[&str]) -> (bool, String) {
    let out = Command::new(program).args(args).output().unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text.trim().to_owned())
}

fn powershell(script: &str) -> (bool, String) {
    run("powershell", &["-NoProfile", "-Command", script])
}

/// Makes Windows Time use only a server on the internet.
fn set_up_time() {
    let provider = r"HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\VMICTimeProvider";
    for (program, args) in [
        // Otherwise the host's clock answers, without the network.
        (
            "reg",
            vec![
                "add",
                provider,
                "/v",
                "Enabled",
                "/t",
                "REG_DWORD",
                "/d",
                "0",
                "/f",
            ],
        ),
        ("sc", vec!["config", "w32time", "start=", "demand"]),
        ("net", vec!["start", "w32time"]),
        (
            "w32tm",
            vec![
                "/config",
                "/manualpeerlist:time.windows.com,0x8",
                "/syncfromflags:manual",
                "/update",
            ],
        ),
    ] {
        println!("{program}: {}", run(program, &args).1);
    }
}

/// Windows Time (a svchost service) asks its server for the time.
fn time_syncs() -> bool {
    // A restart drops what it learned before, so a sync needs the network.
    run("net", &["stop", "w32time"]);
    run("net", &["start", "w32time"]);
    for attempt in 1..=3 {
        let (ok, text) = run("w32tm", &["/resync", "/rediscover"]);
        println!("w32tm, try {attempt}: {ok}: {text}");
        if ok && text.contains("completed successfully") {
            return true;
        }
        std::thread::sleep(Duration::from_secs(5));
    }
    false
}

/// Windows Update (a svchost service) looks for updates online.
fn update_searches() -> bool {
    let (ok, text) = powershell(
        "try { $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); \
         $s.Online = $true; $s.ServerSelection = 2; \
         $null = $s.Search('IsInstalled=0 and IsHidden=0 and Type=''Driver'''); 'found'; exit 0 } \
         catch { $_.Exception.Message; exit 1 }",
    );
    println!("Windows Update search: {ok}: {text}");
    ok
}

/// The harmless service to test with, and how to see it use the network.
fn probe() -> (&'static str, fn() -> bool) {
    set_up_time();
    if time_syncs() {
        println!("testing with Windows Time");
        return ("w32time", time_syncs);
    }
    assert!(
        update_searches(),
        "neither Windows Time nor Windows Update can reach the network on this machine, \
         even unblocked: nothing can be learned here"
    );
    println!("testing with Windows Update");
    ("wuauserv", update_searches)
}

/// Whether programs and name lookups still work.
fn online() -> bool {
    run("ipconfig", &["/flushdns"]);
    let (ok, text) = run(
        "curl.exe",
        &[
            "--silent",
            "--show-error",
            "--output",
            "NUL",
            "--max-time",
            "20",
            "https://example.com",
        ],
    );
    println!("curl: {ok}: {text}");
    ok
}

#[test]
#[ignore = "needs administrator rights and the internet; run with --ignored on GitHub"]
fn blocking_one_service_beats_our_svchost_exemption() {
    if !on_github() {
        return;
    }
    let _cleanup = Cleanup;
    let (key, works) = probe();
    let sid = service_sid(key).unwrap();
    println!("{key} is {sid}");
    // Opening adds the "never block svchost" exemption, as in real use.
    let firewall = Firewall::open_for_tests().expect("opening WFP needs administrator rights");
    assert!(works(), "must work before anything is blocked");

    firewall.block_service(key, &sid).unwrap();
    firewall.block_service(key, &sid).unwrap(); // blocking twice is harmless
    assert!(!works(), "the blocked service must not reach the network");
    assert!(online(), "everything else stays online");
    assert_eq!(firewall.rules().unwrap(), vec![Block::service(key)]);

    assert!(firewall.unblock(&Block::service(key)).unwrap());
    assert!(
        !firewall.unblock(&Block::service(key)).unwrap(),
        "already unblocked"
    );
    assert!(firewall.rules().unwrap().is_empty());
    assert!(works(), "works again after unblocking");

    // "Remove all" (pausing, the emergency switch) covers services too.
    firewall.block_service(key, &sid).unwrap();
    assert!(firewall.remove_all().unwrap() >= 4);
    assert!(firewall.rules().unwrap().is_empty());
    assert!(works(), "works again after removing everything");
}

#[test]
#[ignore = "needs administrator rights and the internet; run with --ignored on GitHub"]
fn blocking_one_service_leaves_another_alone() {
    if !on_github() {
        return;
    }
    let _cleanup = Cleanup;
    let (key, works) = probe();
    let firewall = Firewall::open_for_tests().unwrap();
    // DiagTrack (telemetry) also runs in svchost.
    let other = "diagtrack";
    firewall
        .block_service(other, &service_sid(other).unwrap())
        .unwrap();
    assert!(works(), "{key} is not {other}");
    assert!(online());
}

#[test]
#[ignore = "needs administrator rights and the internet; run with --ignored on GitHub"]
fn the_exemption_still_protects_svchost() {
    if !on_github() {
        return;
    }
    let _cleanup = Cleanup;
    set_up_time();
    if !time_syncs() {
        println!("skipped: Windows Time can't reach its server on this machine");
        return;
    }
    let firewall = Firewall::open_for_tests().unwrap();
    let addresses: Vec<IpAddr> = (TIME_SERVER, 123)
        .to_socket_addrs()
        .unwrap()
        .map(|a| a.ip())
        .collect();
    for ip in &addresses {
        firewall.block(&Block::address(*ip, None).unwrap()).unwrap();
    }
    assert!(
        time_syncs(),
        "an every-app address block must not stop a Windows service"
    );
}

/// BITS connects while acting for the user who asked for the download, so
/// its own ID may not match. Only reported: whatever happens is written into
/// the known limits.
#[test]
#[ignore = "needs administrator rights and the internet; run with --ignored on GitHub"]
fn bits_while_acting_for_a_user() {
    if !on_github() {
        return;
    }
    let _cleanup = Cleanup;
    let download = || {
        let target = std::env::temp_dir().join(format!("wa-bits-{}.html", std::process::id()));
        let _ = std::fs::remove_file(&target);
        let started = Instant::now();
        let (ok, text) = powershell(&format!(
            "$j = Start-BitsTransfer -Source 'https://example.com/' -Destination '{}' -Asynchronous; \
             $end = (Get-Date).AddSeconds(60); \
             while ((Get-Date) -lt $end -and $j.JobState -in 'Queued','Connecting','Transferring','Suspended') \
             {{ Start-Sleep 1; $j = Get-BitsTransfer -JobId $j.JobId }}; \
             \"$($j.JobState) $($j.ErrorDescription)\"; \
             if ($j.JobState -eq 'Transferred') {{ Complete-BitsTransfer $j; exit 0 }}; \
             Remove-BitsTransfer $j; exit 1",
            target.display()
        ));
        println!("BITS after {:?}: {ok}: {text}", started.elapsed());
        let _ = std::fs::remove_file(&target);
        ok
    };
    if !download() {
        println!("RESULT BITS: can't download here even unblocked; nothing learned");
        return;
    }
    let firewall = Firewall::open_for_tests().unwrap();
    firewall
        .block_service("bits", &service_sid("bits").unwrap())
        .unwrap();
    println!(
        "RESULT BITS: while blocked, a download for a user {}",
        if download() {
            "still got through"
        } else {
            "was stopped"
        }
    );
}
