use anyhow::{Context, Result, bail};
use secrecy::SecretBox;
use std::io::BufRead;
use zeroize::Zeroizing;

const SECRET_ENV: &str = "MESSENGER_MCP_SECRET";

pub fn read_master_secret(secret_stdin: bool) -> Result<SecretBox<[u8]>> {
    let mut secret = if secret_stdin {
        read_stdin_secret()?
    } else if let Ok(value) = std::env::var(SECRET_ENV) {
        // SAFETY: secret ingestion runs synchronously at process startup, before the
        // Tokio runtime or any application tasks are created.
        unsafe { std::env::remove_var(SECRET_ENV) };
        Zeroizing::new(value.into_bytes())
    } else {
        let value = rpassword::prompt_password("Master secret: ")
            .context("failed to read master secret from terminal")?;
        Zeroizing::new(value.into_bytes())
    };

    while matches!(secret.last(), Some(b'\n' | b'\r')) {
        secret.pop();
    }
    if secret.is_empty() {
        bail!("master secret must not be empty");
    }

    let secret = std::mem::take(&mut *secret).into_boxed_slice();
    Ok(SecretBox::new(secret))
}

fn read_stdin_secret() -> Result<Zeroizing<Vec<u8>>> {
    let stdin = std::io::stdin();
    let mut input = Zeroizing::new(Vec::new());
    stdin
        .lock()
        .read_until(b'\n', &mut input)
        .context("failed to read master secret from stdin")?;
    Ok(input)
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trims_line_endings_without_trimming_secret_spaces() {
        let mut secret = Zeroizing::new(b" secret \r\n".to_vec());
        while matches!(secret.last(), Some(b'\n' | b'\r')) {
            secret.pop();
        }
        assert_eq!(secret.as_slice(), b" secret ");
    }
}