use anyhow::Result;
use configparser::ini::Ini;
use log::{debug, warn};
use std::env;
use std::path::Path;

#[derive(Debug, Clone)]
pub struct Config {
    pub threatfox_api_key: Option<String>,
    pub key_loaded_from_config: bool,
    pub insecure_config_key_detected: bool,
    pub secret_hygiene_message: Option<String>,
    pub api_request_delay: f64,
    pub api_max_retries: u32,
    pub api_retry_backoff: f64,
}

/// The value of the API key in patrolman.conf.example
const PLACEHOLDER_KEY: &str = "key_goes_here";

/// Return the API key without quotes and spaces, or `None` if it is empty or the placeholder
fn usable_key(text: &str) -> Option<String> {
    let key = text.trim().trim_matches('"').trim();
    (!key.is_empty() && key != PLACEHOLDER_KEY).then(|| key.to_string())
}

impl Config {
    /// Use the key from the environment instead of the one from the file. If the variable is set
    /// but empty, no key is used.
    fn use_env_key(&mut self, env_key: &str) {
        self.threatfox_api_key = usable_key(env_key);
        self.key_loaded_from_config = false;
    }

    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let mut config = Config::default();

        // Try to load from config file
        if path.as_ref().exists() {
            let mut ini = Ini::new();
            let loaded_config = ini.load(path.as_ref().to_str().unwrap());

            if loaded_config.is_err() {
                warn!("Failed to load config file: {}", path.as_ref().display());
                return Ok(config);
            }

            // Load API key from config file
            if let Some(key) = ini.get("default", "threatfox_api_key") {
                if let Some(cleaned_key) = usable_key(&key) {
                    // Secret hygiene guardrail: detect likely real keys in repo-local config files.
                    let key_looks_real = cleaned_key.len() >= 24
                        && cleaned_key.chars().all(|c| c.is_ascii_hexdigit());
                    let is_repo_local_patrolman_conf = path
                        .as_ref()
                        .file_name()
                        .and_then(|f| f.to_str())
                        .map(|f| f.eq_ignore_ascii_case("patrolman.conf"))
                        .unwrap_or(false)
                        && Path::new(".git").exists();

                    if key_looks_real && is_repo_local_patrolman_conf {
                        config.insecure_config_key_detected = true;
                        config.secret_hygiene_message = Some(
                            "Detected what looks like a real API key in repo-local patrolman.conf. Prefer THREATFOX_API_KEY environment variable and keep patrolman.conf uncommitted or placeholder-only."
                                .to_string(),
                        );
                    }

                    config.threatfox_api_key = Some(cleaned_key);
                    config.key_loaded_from_config = true;
                }
            }

            // Load rate limiting settings
            if let Some(delay) = ini.get("default", "api_request_delay") {
                if let Ok(val) = delay.parse::<f64>() {
                    config.api_request_delay = val;
                }
            }

            if let Some(retries) = ini.get("default", "api_max_retries") {
                if let Ok(val) = retries.parse::<u32>() {
                    config.api_max_retries = val;
                }
            }

            if let Some(backoff) = ini.get("default", "api_retry_backoff") {
                if let Ok(val) = backoff.parse::<f64>() {
                    config.api_retry_backoff = val;
                }
            }

            debug!("Config file loaded: {}", path.as_ref().display());
        } else {
            debug!("Config file not found: {}", path.as_ref().display());
        }

        // Environment variable takes precedence over config file
        if let Ok(env_key) = env::var("THREATFOX_API_KEY") {
            config.use_env_key(&env_key);
        }

        // Log configuration status
        if config.threatfox_api_key.is_some() {
            debug!("abuse.ch API key configured - ThreatFox and MalwareBazaar enrichment enabled");
        } else {
            warn!("abuse.ch API key not configured - running in limited mode (RIPE lookups only)");
        }

        debug!(
            "API rate limiting: delay={}s, retries={}, backoff={}",
            config.api_request_delay, config.api_max_retries, config.api_retry_backoff
        );

        Ok(config)
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            threatfox_api_key: None,
            key_loaded_from_config: false,
            insecure_config_key_detected: false,
            secret_hygiene_message: None,
            api_request_delay: 0.1,
            api_max_retries: 3,
            api_retry_backoff: 2.0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_and_empty_keys_are_not_used() {
        for text in ["", "  ", "\"\"", "key_goes_here", " \"key_goes_here\" "] {
            assert_eq!(usable_key(text), None, "{text:?}");
        }
        assert_eq!(usable_key(" \"abc123\" ").as_deref(), Some("abc123"));
    }

    #[test]
    fn environment_replaces_the_key_from_the_file() {
        for (env_key, expected) in [
            ("other", Some("other")),
            ("", None),
            ("key_goes_here", None),
        ] {
            let mut config = Config {
                threatfox_api_key: Some("abc123".to_string()),
                key_loaded_from_config: true,
                ..Config::default()
            };
            config.use_env_key(env_key);
            assert_eq!(config.threatfox_api_key.as_deref(), expected);
            assert!(!config.key_loaded_from_config);
        }
    }
}
