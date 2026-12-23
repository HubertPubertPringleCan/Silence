//! `silence-native-host`: the browser starts this for the silence extension and talks to it over
//! stdin/stdout (native messaging). Nothing else may be printed to stdout.

use silence_core::native::{read_message, serve, write_message, Host};

fn main() {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut input = stdin.lock();
    let mut output = stdout.lock();
    match Host::from_system() {
        Ok(mut host) => {
            let _ = serve(&mut host, &mut input, &mut output);
        }
        Err(e) => {
            // Settings can't be read: answer every request with the reason, so the extension can show it.
            while let Ok(Some(req)) = read_message(&mut input) {
                let answer = serde_json::json!({
                    "ok": false, "code": "setup", "id": req.get("id"),
                    "error": format!("Silence can't start: {e}"),
                });
                if write_message(&mut output, &answer).is_err() {
                    break;
                }
            }
        }
    }
}
