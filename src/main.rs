use hudhook::inject::Process;
use memory_rs::internal::process_info::ProcessInfo;
use swqols::game::{aob::ALL, version};

fn main() {
    if std::env::args().any(|arg| arg == "--check") {
        check_patterns();
        return;
    }

    inject();
}

fn inject() {
    println!("swQolSuite Injector");

    // basically if running using cargo, look in the right target/ folder for it
    // otherwise if there's a swqols.dll in the working directory, use it.
    let mut cur_exe = std::env::current_exe().unwrap();
    cur_exe.push("..");
    cur_exe.push("swqols.dll");

    let dll_path = cur_exe.canonicalize().unwrap();

    println!("Injecting DLL @ {dll_path:?}");
    Process::by_name("stormworks64.exe")
        .expect("Failed to find stormworks64.exe")
        .inject(dll_path)
        .expect("Failed to inject DLL");
}

/// Scan the running game and report every pattern. This does not inject the DLL.
fn check_patterns() {
    println!("swQolSuite pattern check");

    let process = match ProcessInfo::new(Some("stormworks64.exe")) {
        Ok(process) => process,
        Err(error) => {
            eprintln!("Could not open stormworks64.exe: {error}");
            std::process::exit(2);
        },
    };

    let mut passed = 0;
    let mut failed = 0;
    let mut skipped = 0;

    for &aob in ALL {
        match aob.find(&process.region) {
            Ok(address) => {
                passed += 1;
                println!("OK    {address:#x}  {}  [{}]", aob.finds, aob.version);
            },
            Err(_) if aob.version != version::V1_15_28 => {
                skipped += 1;
                println!("SKIP  {}  [{}] (legacy pattern)", aob.finds, aob.version);
            },
            Err(error) => {
                failed += 1;
                println!("FAIL  {}  [{}]", aob.finds, aob.version);
                println!("      {error}");
            },
        }
    }

    println!("{passed} matched, {failed} failed, {skipped} legacy patterns skipped");

    if failed > 0 {
        std::process::exit(1);
    }
}
