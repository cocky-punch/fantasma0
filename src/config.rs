use serde::Deserialize;
use serde::de::DeserializeOwned;
use std::error;
use std::io::{Error as IoError, ErrorKind};
use std::sync::Arc;
use std::sync::LazyLock;
use std::{fs, path::Path};

// Argon2 - time cost
const BASE_DIFFICULTY: u64 = 2; // ~5-10 seconds
const MAX_DIFFICULTY: u64 = 6; // ~30-60 seconds

const ENV_TESTING: &str = "testing";
const ENV_DEVELOPMENT: &str = "development";
const ENV_PRODUCTION: &str = "production";
const CONFIG_DIR: &str = "./config";
type ConfigResult<T> = Result<T, Box<dyn error::Error + Send + Sync>>;

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    pub server: ServerConfig,
    pub pow_challenge: PowChallendgeConfig,
    pub traps: TrapConfig,
    pub target: TargetConfig,
    pub persistence: PersistenceConfig,
    pub admin: AdminConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub port: Option<u16>,
    pub js_check_enabled: bool,
    pub pow_token_secret: String, //FIXME - make it <redacted>; move to [pow_challenge]
    pub js_token_secret: String,  //FIXME - make it <redacted>
    pub operation_mode: OperationMode,
    pub log_level: String, //TODO: enum

    //these URL-s must not be checked
    pub skip_paths: Vec<String>,
    pub skip_extensions: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PowChallendgeAlgorithm {
    Sha256,
    Argon2,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PowChallendgeConfig {
    pub algorithm: PowChallendgeAlgorithm,

    //TODO remove
    pub difficulty: u8,
    //
    pub base_difficulty: u8,
    pub max_difficulty: u8,
    pub cookie_duration_days: u64,
    pub rate_limit_window_minutes: u8,
    pub max_requests_per_window: u8,
    pub suspicion_threshold: u8,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TrapConfig {
    pub paths: Vec<String>,
    pub ttl_seconds: u64,
    pub purge_interval: u64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct TargetConfig {
    pub origin_url: String,
}

#[derive(Debug, Deserialize, Clone, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum OperationMode {
    ValidationWithProxy, // WAF validates and proxies
    Validation,          // WAF validates, web server proxies
}

#[derive(Debug, Deserialize, Clone)]
pub struct PersistenceConfig {
    pub sqlite_path: String,
}

#[derive(Clone, Deserialize)]
pub struct AdminConfig {
    pub user_name: String,
    pub password: String,
    pub cookie_validity_in_days: Option<u64>,
    pub base_path_prefix: String,
}

impl std::fmt::Debug for AdminConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminConfig")
            .field("user_name", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

pub fn load_config<T>() -> ConfigResult<T>
where
    T: DeserializeOwned,
{
    let env = std::env::var("APP_ENV").unwrap_or_else(|_| ENV_DEVELOPMENT.to_string());

    /* Validate the environment name. */
    match env.as_str() {
        ENV_DEVELOPMENT | ENV_TESTING | ENV_PRODUCTION => {}
        _ => {
            return Err(IoError::new(
                ErrorKind::InvalidInput,
                format!("Invalid APP_ENV value: {env}"),
            )
            .into());
        }
    }

    let config_dir = std::path::Path::new(CONFIG_DIR);

    /* Load shared defaults. */
    let config_path = config_dir.join("config.toml");
    let config_content = fs::read_to_string(config_path)?;
    let mut config_value: toml::Value = toml::from_str(&config_content)?;

    /* Merge environment-specific configuration. */
    let environment_path = config_dir.join(format!("config.{env}.toml"));
    merge_config_file(&mut config_value, &environment_path.to_string_lossy())?;

    /* Merge instance-specific configuration. */
    let local_config_path = config_dir.join("config.local.toml");
    merge_config_file(&mut config_value, &local_config_path.to_string_lossy())?;

    /* Apply environment-variable overrides. */
    merge_environment_variables(&mut config_value);

    /* Deserialize the final configuration. */
    let config: T = config_value.try_into()?;

    Ok(config)
}

fn merge_config_file(config: &mut toml::Value, path: &str) -> ConfigResult<()> {
    match fs::read_to_string(path) {
        Ok(content) => {
            let overlay: toml::Value = toml::from_str(&content)?;
            merge_toml(config, overlay);
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    Ok(())
}

fn merge_toml(base: &mut toml::Value, overlay: toml::Value) {
    match (base, overlay) {
        (toml::Value::Table(base_table), toml::Value::Table(overlay_table)) => {
            for (key, overlay_value) in overlay_table {
                match base_table.get_mut(&key) {
                    Some(base_value) => {
                        merge_toml(base_value, overlay_value);
                    }
                    None => {
                        base_table.insert(key, overlay_value);
                    }
                }
            }
        }
        (base_value, overlay_value) => {
            *base_value = overlay_value;
        }
    }
}

fn merge_environment_variables(config: &mut toml::Value) {
    for (key, raw_value) in std::env::vars() {
        let Some(config_key) = key.strip_prefix("APP_") else {
            continue;
        };

        /* APP_ENV selects the environment; it is not a config key. */
        if config_key == "ENV" {
            continue;
        }

        let path: Vec<String> = config_key
            .split("__")
            .map(|part| part.to_lowercase())
            .collect();

        if path.iter().any(|part| part.is_empty()) {
            continue;
        }

        let value = parse_environment_value(&raw_value);
        set_nested_value(config, &path, value);
    }
}

fn parse_environment_value(raw_value: &str) -> toml::Value {
    /* Try to interpret the value as TOML first. */
    let wrapped_value = format!("value = {raw_value}");

    if let Ok(toml::Value::Table(mut table)) = toml::from_str::<toml::Value>(&wrapped_value) {
        if let Some(value) = table.remove("value") {
            return value;
        }
    }

    /* Values that aren't valid TOML expressions become strings. */
    toml::Value::String(raw_value.to_string())
}

fn set_nested_value(config: &mut toml::Value, path: &[String], value: toml::Value) {
    if path.is_empty() {
        return;
    }

    let toml::Value::Table(table) = config else {
        return;
    };

    if path.len() == 1 {
        table.insert(path[0].clone(), value);
        return;
    }

    let child = table
        .entry(path[0].clone())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));

    if !child.is_table() {
        *child = toml::Value::Table(toml::map::Map::new());
    }

    set_nested_value(child, &path[1..], value);
}

pub static CONFIG: LazyLock<Config> =
    LazyLock::new(|| load_config().expect("failed to load application configuration"));
