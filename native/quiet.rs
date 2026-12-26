// Linux participant daemons pass their state through authenticated local RPC.
// Leave the signal handling and process identity of the native service intact.
fn quiet_start(label: &str) {
    use std::{env, fs, os::unix::process::CommandExt, path::Path, process::{Command, Stdio}};
    let sink = Path::new("/dev/null");
    let output = fs::read_link("/proc/self/fd/1");
    let errors = fs::read_link("/proc/self/fd/2");
    let (Ok(output), Ok(errors)) = (output, errors) else {
        eprintln!("Private participant output could not be configured.");
        std::process::exit(1);
    };
    if output == sink && errors == sink {
        return;
    }
    eprintln!("{label} starting. Use participant status for readiness.");
    if let Ok(executable) = env::current_exe() {
        let _error = Command::new(executable).args(env::args_os().skip(1))
            .stdout(Stdio::null()).stderr(Stdio::null()).exec();
    }
    eprintln!("Participant service could not start.");
    std::process::exit(1);
}
