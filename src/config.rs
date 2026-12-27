use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::time::Duration;

use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use crossterm::terminal::{disable_raw_mode, enable_raw_mode};
use serde::{Deserialize, Serialize};

use crate::crypto;
use crate::theme::Theme;
use crate::types::{format_nl_id, get_config_dir, get_config_path, Config, Contact, Error};

/// Legacy config format for backward compatibility
#[derive(Debug, Serialize, Deserialize)]
struct LegacyConfig {
    nl_id: String,
    display_name: String,
    private_key_encrypted: Vec<u8>,
    public_key: Vec<u8>,
    salt: Option<Vec<u8>>,
    nonce: Option<Vec<u8>>,
    tor_address: Option<String>,
    listen_port: Option<u16>,
    transport_mode: Option<String>,
    contacts: Vec<LegacyContact>,
}

#[derive(Debug, Serialize, Deserialize)]
struct LegacyContact {
    nl_id: String,
    alias: Option<String>,
    tor_address: Option<String>,
    #[serde(default)]
    public_key: Option<Vec<u8>>,
}

/// Read a secret without echoing its characters, showing one asterisk per key.
pub fn prompt_masked(prompt: &str) -> Result<String, Error> {
    enable_raw_mode()?;
    let result = (|| -> Result<String, Error> {
        let mut stdout = io::stdout();
        write!(stdout, "{}", prompt)?;
        stdout.flush()?;

        let mut secret = String::new();
        loop {
            let key = match event::read()? {
                Event::Key(key) if key.kind != KeyEventKind::Release => key,
                _ => continue,
            };
            match key.code {
                KeyCode::Enter => break,
                KeyCode::Char('c' | 'C') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "passphrase entry interrupted",
                    )
                    .into());
                }
                KeyCode::Char(character)
                    if !key.modifiers.contains(KeyModifiers::CONTROL)
                        && !key.modifiers.contains(KeyModifiers::ALT) =>
                {
                    secret.push(character);
                    write!(stdout, "*")?;
                    stdout.flush()?;
                }
                KeyCode::Backspace if secret.pop().is_some() => {
                    write!(stdout, "\x08 \x08")?;
                    stdout.flush()?;
                }
                _ => {}
            }
        }

        write!(stdout, "\r\x1B[2K")?;
        stdout.flush()?;
        Ok(secret)
    })();
    let restore_result = disable_raw_mode();
    match (result, restore_result) {
        (Ok(secret), Ok(())) => Ok(secret),
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(error.into()),
    }
}

/// True if any contact (other than `except_nl_id`) already uses `alias`,
/// compared case-insensitively.
pub fn alias_taken(config: &Config, alias: &str, except_nl_id: Option<&str>) -> bool {
    let alias_lower = alias.to_lowercase();
    config
        .contacts
        .values()
        .any(|c| Some(c.nl_id.as_str()) != except_nl_id && c.alias.to_lowercase() == alias_lower)
}

/// Remove a contact whose alias matches `alias` (case-insensitive). Returns
/// `true` when a contact was removed, `false` when none matched. Does **not**
/// persist the change — the caller is responsible for `config::save`.
pub fn remove_contact_by_alias(config: &mut Config, alias: &str) -> Result<bool, Error> {
    let alias_lower = alias.to_lowercase();
    let Some(nl_id) = config
        .contacts
        .values()
        .find(|c| c.alias.to_lowercase() == alias_lower)
        .map(|c| c.nl_id.clone())
    else {
        return Ok(false);
    };
    config.contacts.remove(&nl_id);
    Ok(true)
}

pub fn initialize_silent() -> Result<(Config, String), Error> {
    let config_dir = get_config_dir();
    fs::create_dir_all(&config_dir)?;

    let (signing_key, verifying_key) = crypto::generate_keypair();
    let nl_id = format_nl_id(&verifying_key.to_bytes());

    let passphrase = prompt_masked("\nEnter passphrase to encrypt private key: ")?;
    let encrypted_key = crypto::encrypt_private_key(&signing_key.to_bytes(), &passphrase)?;

    let config = Config {
        nl_id,
        display_name: String::new(),
        private_key_encrypted: encrypted_key,
        public_key: verifying_key.to_bytes().to_vec(),
        tor_address: None,
        download_dir: None,
        contacts: HashMap::new(),
        groups: HashMap::new(),
        theme: Theme::default(),
    };

    let config_path = get_config_path();
    for _ in 0..3 {
        match fs::write(&config_path, toml::to_string(&config)?) {
            Ok(_) => return Ok((config, passphrase)),
            Err(e) if e.to_string().contains("being used by another process") => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(e) => return Err(e.into()),
        }
    }
    Err(anyhow::anyhow!(
        "Config file is locked. Close other nite-CLi.exe instances."
    ))
}

pub fn load() -> Result<Config, Error> {
    let config = fs::read_to_string(get_config_path())?;

    // Try parsing as new format first
    if let Ok(config) = toml::from_str::<Config>(&config) {
        return Ok(config);
    }

    // Try parsing as legacy format
    if let Ok(legacy) = toml::from_str::<LegacyConfig>(&config) {
        let mut contacts = HashMap::new();
        for contact in legacy.contacts {
            contacts.insert(
                contact.nl_id.clone(),
                Contact {
                    nl_id: contact.nl_id.clone(),
                    alias: contact.alias.unwrap_or_else(|| contact.nl_id.clone()),
                    tor_address: contact.tor_address.unwrap_or_default(),
                    public_key: contact.public_key.unwrap_or_default(),
                },
            );
        }

        let private_key_encrypted = if let (Some(salt), Some(nonce)) = (&legacy.salt, &legacy.nonce)
        {
            let mut blob =
                Vec::with_capacity(salt.len() + nonce.len() + legacy.private_key_encrypted.len());
            blob.extend_from_slice(salt);
            blob.extend_from_slice(nonce);
            blob.extend_from_slice(&legacy.private_key_encrypted);
            blob
        } else {
            legacy.private_key_encrypted
        };

        let migrated = Config {
            nl_id: legacy.nl_id,
            display_name: legacy.display_name,
            private_key_encrypted,
            public_key: legacy.public_key,
            tor_address: legacy.tor_address,
            download_dir: None,
            contacts,
            groups: HashMap::new(),
            theme: Theme::default(),
        };

        save(&migrated)?;
        println!("[nite] Migrated config to new format");
        return Ok(migrated);
    }

    // If both fail, return a helpful error
    Err(anyhow::anyhow!(
        "Config file is corrupted or in an unsupported format.\n\
        Please delete {} and run 'init' to create a new config.",
        get_config_path().display()
    ))
}

pub fn save(config: &Config) -> Result<(), Error> {
    fs::create_dir_all(get_config_dir())?;
    fs::write(get_config_path(), toml::to_string(config)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_config() -> Config {
        Config {
            nl_id: "NL-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG".to_string(),
            display_name: "tester".to_string(),
            private_key_encrypted: vec![1, 2, 3],
            public_key: vec![0u8; 32],
            tor_address: None,
            download_dir: None,
            contacts: HashMap::new(),
            groups: HashMap::new(),
            theme: Theme::default(),
        }
    }

    fn contact(nl_id: &str, alias: &str) -> Contact {
        Contact {
            nl_id: nl_id.to_string(),
            alias: alias.to_string(),
            tor_address: "abc123.onion:4444".to_string(),
            public_key: Vec::new(),
        }
    }

    #[test]
    fn alias_taken_is_case_insensitive_and_excludes_excepted_contact() {
        let mut config = sample_config();
        config
            .contacts
            .insert("NL-ONE".to_string(), contact("NL-ONE", "Alice"));

        assert!(alias_taken(&config, "alice", None));
        assert!(alias_taken(&config, "ALICE", None));
        assert!(!alias_taken(&config, "bob", None));
        // Updating Alice herself keeps her alias valid.
        assert!(!alias_taken(&config, "alice", Some("NL-ONE")));
        // The same alias looked at from another contact's perspective is taken.
        assert!(alias_taken(&config, "alice", Some("NL-TWO")));
    }

    #[test]
    fn remove_contact_by_alias_removes_case_insensitively() {
        let mut config = sample_config();
        config
            .contacts
            .insert("NL-ONE".to_string(), contact("NL-ONE", "Alice"));
        config
            .contacts
            .insert("NL-TWO".to_string(), contact("NL-TWO", "Bob"));

        assert!(remove_contact_by_alias(&mut config, "ALICE").unwrap());
        assert_eq!(config.contacts.len(), 1);
        assert!(config.contacts.contains_key("NL-TWO"));

        assert!(!remove_contact_by_alias(&mut config, "Charlie").unwrap());
        assert_eq!(config.contacts.len(), 1);
    }
}
