//! Token credentials and service URLs, taken as `s10k` takes them (`ToolCmd.globalInit()` and
//! `ProfileUtils` in `sn-cli`), so that an existing `s10k` set-up works unchanged:
//!
//! - `~/.s10k/credentials` is TOML: a default profile's `sn_token_id` and `sn_token_secret` at the
//!   top level, and named profiles as `[NAME]` tables with the same keys;
//! - `~/.s10k/config` is TOML: settings at the top level, and a profile's own settings under
//!   `[profile.NAME]`, which take the place of top-level settings of the same name.

use std::{
  fmt, fs,
  path::{Path, PathBuf},
};

use color_eyre::eyre::{eyre, Result};
use openapi_tui::reqwest::Url;
use toml::{Table, Value};

/// The environment variable for a token ID, as in `s10k`.
pub const TOKEN_ID_ENV: &str = "SN_TOKEN_ID";

/// The environment variable for a token secret, as in `s10k`.
pub const TOKEN_SECRET_ENV: &str = "SN_TOKEN_SECRET";

/// The base URL of SolarNetwork's services, when a profile's `service-urls` do not say otherwise.
pub const DEFAULT_SERVICE_URL: &str = "https://data.solarnetwork.net";

/// A SolarNetwork security token.
#[derive(Clone, PartialEq, Eq)]
pub struct Token {
  pub id: String,
  pub secret: String,
}

impl fmt::Debug for Token {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Token").field("id", &self.id).field("secret", &"<redacted>").finish()
  }
}

/// Where a token came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
  /// A named profile, from `-P` or `--profile`.
  Profile(String),
  /// The `-u` and `-p` options.
  Options,
  /// The `SN_TOKEN_ID` and `SN_TOKEN_SECRET` environment variables.
  Environment,
  /// The default profile: the top-level keys of `~/.s10k/credentials`.
  DefaultProfile,
}

impl fmt::Display for Source {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Source::Profile(name) => write!(f, "profile {name}"),
      Source::Options => f.write_str("the command line"),
      Source::Environment => write!(f, "{TOKEN_ID_ENV} and {TOKEN_SECRET_ENV}"),
      Source::DefaultProfile => f.write_str("the default profile"),
    }
  }
}

/// The `s10k` files, `~/.s10k/credentials` and `~/.s10k/config`.
#[derive(Debug, Default)]
pub struct S10kFiles {
  /// Where the credentials are read from.
  pub credentials_path: PathBuf,
  credentials: Table,
  config: Table,
  /// Problems reading the files. As in `s10k`, they are reported, and the file is ignored.
  pub warnings: Vec<String>,
}

impl S10kFiles {
  /// Read the files in `<home>/.s10k`. A file that does not exist is taken as empty.
  pub fn load(home: &Path) -> Self {
    let dir = home.join(".s10k");
    let mut warnings = Vec::new();
    let credentials = read_toml(&dir.join("credentials"), &mut warnings);
    let config = read_toml(&dir.join("config"), &mut warnings);
    Self { credentials_path: dir.join("credentials"), credentials, config, warnings }
  }

  /// A profile's token, or with no name the default profile's: `None` unless it has both a
  /// token ID and a secret.
  fn profile_token(&self, name: Option<&str>) -> Option<Token> {
    let table = match name {
      Some(name) => self.credentials.get(name)?.as_table()?,
      None => &self.credentials,
    };
    let id = table.get("sn_token_id")?.as_str()?;
    let secret = table.get("sn_token_secret")?.as_str()?;
    (!id.trim().is_empty() && !secret.is_empty()).then(|| Token { id: id.into(), secret: secret.into() })
  }

  /// The settings for a profile: the top-level ones, with the profile's own in place of any of the
  /// same name. With no name, the top-level settings alone.
  fn profile_config(&self, name: Option<&str>) -> Table {
    let mut config = self.config.clone();
    let profiles = config.remove("profile");
    if let (Some(name), Some(Value::Table(profiles))) = (name, profiles) {
      if let Some(Value::Table(profile)) = profiles.get(name) {
        config.extend(profile.clone());
      }
    }
    config
  }
}

fn read_toml(path: &Path, warnings: &mut Vec<String>) -> Table {
  match fs::read_to_string(path) {
    Ok(text) => text.parse::<Table>().unwrap_or_else(|e| {
      warnings.push(format!("ignoring {}: {}", path.display(), e.message()));
      Table::new()
    }),
    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Table::new(),
    Err(e) => {
      warnings.push(format!("ignoring {}: {e}", path.display()));
      Table::new()
    },
  }
}

/// The token to sign with, and the settings to use.
#[derive(Debug)]
pub struct Resolved {
  /// The token and where it came from, or `None` to send requests unsigned.
  pub token: Option<(Token, Source)>,
  /// The profile's settings, from `~/.s10k/config`.
  pub config: Table,
}

/// Choose the token as `s10k` does:
///
/// 1. a named profile (`profile`) wins;
/// 2. otherwise the token ID and secret options, when both are given;
/// 3. then the `SN_TOKEN_ID` and `SN_TOKEN_SECRET` environment variables, when both are set;
/// 4. then the default profile.
///
/// One difference from `s10k`: a named profile that does not exist is an error, rather than a
/// silent fall back to the other sources, because signing with other credentials than the ones
/// asked for would surprise.
///
/// A `secret` of `Some("")` stands for `-p` given without a value: the secret is then asked for
/// with `prompt`, if a token ID was given.
pub fn resolve(
  files: &S10kFiles,
  profile: Option<&str>,
  token_id: Option<&str>,
  secret: Option<&str>,
  env: impl Fn(&str) -> Option<String>,
  prompt: impl FnOnce() -> Result<String>,
) -> Result<Resolved> {
  if let Some(name) = profile.filter(|name| !name.trim().is_empty()) {
    let token = files.profile_token(Some(name)).ok_or_else(|| {
      eyre!(
        "profile {name} was not found in {}, or it lacks sn_token_id or sn_token_secret",
        files.credentials_path.display()
      )
    })?;
    return Ok(Resolved {
      token: Some((token, Source::Profile(name.into()))),
      config: files.profile_config(Some(name)),
    });
  }

  let config = files.profile_config(None);
  let token_id = token_id.filter(|id| !id.trim().is_empty());
  let secret = match (token_id, secret) {
    (Some(_), Some("")) => Some(prompt()?),
    (_, secret) => secret.map(String::from),
  };
  let token = if let (Some(id), Some(secret)) = (token_id, secret.filter(|secret| !secret.is_empty())) {
    Some((Token { id: id.into(), secret }, Source::Options))
  } else if let (Some(id), Some(secret)) =
    (env(TOKEN_ID_ENV).filter(|id| !id.trim().is_empty()), env(TOKEN_SECRET_ENV).filter(|secret| !secret.is_empty()))
  {
    Some((Token { id, secret }, Source::Environment))
  } else {
    files.profile_token(None).map(|token| (token, Source::DefaultProfile))
  };
  Ok(Resolved { token, config })
}

/// A SolarNetwork service with an OpenAPI spec.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Service {
  #[value(name = "solarquery")]
  SolarQuery,
  #[value(name = "solaruser")]
  SolarUser,
}

impl Service {
  /// Every service.
  pub const ALL: [Service; 2] = [Self::SolarQuery, Self::SolarUser];

  /// The service's key in `service-urls`, and its path.
  pub fn key(self) -> &'static str {
    match self {
      Self::SolarQuery => "solarquery",
      Self::SolarUser => "solaruser",
    }
  }
}

/// A service's base URL: the profile's `service-urls` setting, else SolarNetwork's.
pub fn service_url(config: &Table, service: Service) -> String {
  config
    .get("service-urls")
    .and_then(Value::as_table)
    .and_then(|urls| urls.get(service.key()))
    .and_then(Value::as_str)
    .unwrap_or(DEFAULT_SERVICE_URL)
    .to_string()
}

/// The URL of a service's OpenAPI spec, `<base URL>/<service>/api-docs`. As with `s10k`'s
/// service URLs, a path in the base URL is kept in front of the service's path.
pub fn spec_url(config: &Table, service: Service) -> Result<String> {
  let base = service_url(config, service);
  let mut url = Url::parse(&base).map_err(|e| eyre!("the {} service URL {base} is not valid: {e}", service.key()))?;
  let path = format!("{}/{}/api-docs", url.path().trim_end_matches('/'), service.key());
  url.set_path(&path);
  url.set_query(None);
  url.set_fragment(None);
  Ok(url.to_string())
}

/// Whether users other than the owner can read a file. Always `false` where the file system has
/// no Unix permissions, or the file does not exist.
pub fn readable_by_others(path: &Path) -> bool {
  #[cfg(unix)]
  {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|metadata| metadata.permissions().mode() & 0o044 != 0)
  }
  #[cfg(not(unix))]
  {
    let _ = path;
    false
  }
}

#[cfg(test)]
mod tests {
  use std::collections::HashMap;

  use super::*;

  const CREDENTIALS: &str = r#"
sn_token_id = "DEFAULT_ID"
sn_token_secret = "DEFAULT_SECRET"

[home]
sn_token_id = "HOME_ID"
sn_token_secret = "HOME_SECRET"

[half]
sn_token_id = "HALF_ID"
"#;

  const CONFIG: &str = r#"
zone = "UTC"

[service-urls]
solarquery = "https://query.example.com"

[profile.dev]
zone = "Pacific/Auckland"

[profile.dev.service-urls]
solarquery = "http://localhost:9082"
solaruser = "http://localhost:9081"
"#;

  fn files(credentials: &str, config: &str) -> (tempfile::TempDir, S10kFiles) {
    let home = tempfile::tempdir().unwrap();
    fs::create_dir(home.path().join(".s10k")).unwrap();
    fs::write(home.path().join(".s10k/credentials"), credentials).unwrap();
    fs::write(home.path().join(".s10k/config"), config).unwrap();
    let files = S10kFiles::load(home.path());
    (home, files)
  }

  fn env(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
    move |name| map.get(name).cloned()
  }

  fn no_prompt() -> Result<String> {
    panic!("unexpected prompt")
  }

  fn token(id: &str, secret: &str, source: Source) -> Option<(Token, Source)> {
    Some((Token { id: id.into(), secret: secret.into() }, source))
  }

  const ENV: [(&str, &str); 2] = [(TOKEN_ID_ENV, "ENV_ID"), (TOKEN_SECRET_ENV, "ENV_SECRET")];

  #[test]
  fn a_named_profile_wins() {
    let (_home, files) = files(CREDENTIALS, CONFIG);
    let resolved = resolve(&files, Some("home"), Some("OPT_ID"), Some("OPT_SECRET"), env(&ENV), no_prompt).unwrap();
    assert_eq!(resolved.token, token("HOME_ID", "HOME_SECRET", Source::Profile("home".into())));
  }

  #[test]
  fn a_missing_named_profile_is_an_error() {
    let (_home, files) = files(CREDENTIALS, CONFIG);
    let error = resolve(&files, Some("work"), Some("OPT_ID"), Some("OPT_SECRET"), env(&ENV), no_prompt).unwrap_err();
    assert!(error.to_string().contains("profile work was not found"), "{error}");
    let error = resolve(&files, Some("half"), None, None, env(&[]), no_prompt).unwrap_err();
    assert!(error.to_string().contains("profile half"), "{error}");
  }

  #[test]
  fn options_come_before_the_environment() {
    let (_home, files) = files(CREDENTIALS, CONFIG);
    let resolved = resolve(&files, None, Some("OPT_ID"), Some("OPT_SECRET"), env(&ENV), no_prompt).unwrap();
    assert_eq!(resolved.token, token("OPT_ID", "OPT_SECRET", Source::Options));
  }

  #[test]
  fn a_secret_option_without_a_value_prompts() {
    let (_home, files) = files(CREDENTIALS, CONFIG);
    let resolved = resolve(&files, None, Some("OPT_ID"), Some(""), env(&ENV), || Ok("TYPED".into())).unwrap();
    assert_eq!(resolved.token, token("OPT_ID", "TYPED", Source::Options));
  }

  #[test]
  fn no_prompt_without_a_token_id() {
    let (_home, files) = files(CREDENTIALS, CONFIG);
    let resolved = resolve(&files, None, None, Some(""), env(&ENV), no_prompt).unwrap();
    assert_eq!(resolved.token, token("ENV_ID", "ENV_SECRET", Source::Environment));
  }

  #[test]
  fn the_environment_comes_before_the_default_profile() {
    let (_home, files) = files(CREDENTIALS, CONFIG);
    let resolved = resolve(&files, None, Some("OPT_ID"), None, env(&ENV), no_prompt).unwrap();
    assert_eq!(resolved.token, token("ENV_ID", "ENV_SECRET", Source::Environment));
    let resolved = resolve(&files, None, None, None, env(&[(TOKEN_ID_ENV, "ENV_ID")]), no_prompt).unwrap();
    assert_eq!(resolved.token, token("DEFAULT_ID", "DEFAULT_SECRET", Source::DefaultProfile));
  }

  #[test]
  fn the_default_profile_comes_last() {
    let (_home, files) = files(CREDENTIALS, CONFIG);
    let resolved = resolve(&files, None, None, None, env(&[]), no_prompt).unwrap();
    assert_eq!(resolved.token, token("DEFAULT_ID", "DEFAULT_SECRET", Source::DefaultProfile));
  }

  #[test]
  fn credentials_without_a_default_section_or_any_file() {
    let (_home, files) = files("[home]\nsn_token_id = \"H\"\nsn_token_secret = \"S\"\n", "");
    assert_eq!(resolve(&files, None, None, None, env(&[]), no_prompt).unwrap().token, None);
    let empty_home = tempfile::tempdir().unwrap();
    let files = S10kFiles::load(empty_home.path());
    assert!(files.warnings.is_empty());
    assert_eq!(resolve(&files, None, None, None, env(&[]), no_prompt).unwrap().token, None);
  }

  #[test]
  fn a_malformed_file_is_reported_and_ignored() {
    let (_home, files) = files("sn_token_id = ", CONFIG);
    assert_eq!(files.warnings.len(), 1);
    assert!(files.warnings[0].contains("credentials"), "{:?}", files.warnings);
    assert_eq!(resolve(&files, None, None, None, env(&[]), no_prompt).unwrap().token, None);
  }

  #[test]
  fn a_profile_config_replaces_top_level_settings() {
    let (_home, files) = files(CREDENTIALS, CONFIG);
    let config = files.profile_config(Some("dev"));
    assert_eq!(config["zone"].as_str(), Some("Pacific/Auckland"));
    assert_eq!(service_url(&config, Service::SolarUser), "http://localhost:9081");
    let config = files.profile_config(None);
    assert_eq!(config["zone"].as_str(), Some("UTC"));
    assert!(config.get("profile").is_none());
  }

  #[test]
  fn spec_urls_come_from_service_urls() {
    let (_home, files) = files(CREDENTIALS, CONFIG);
    let dev = files.profile_config(Some("dev"));
    assert_eq!(spec_url(&dev, Service::SolarQuery).unwrap(), "http://localhost:9082/solarquery/api-docs");
    assert_eq!(spec_url(&dev, Service::SolarUser).unwrap(), "http://localhost:9081/solaruser/api-docs");
    let top = files.profile_config(None);
    assert_eq!(spec_url(&top, Service::SolarQuery).unwrap(), "https://query.example.com/solarquery/api-docs");
    assert_eq!(spec_url(&top, Service::SolarUser).unwrap(), "https://data.solarnetwork.net/solaruser/api-docs");
  }

  #[test]
  fn a_service_url_path_is_kept() {
    let config: Table = "[service-urls]\nsolarquery = \"https://proxy.example.com/sn/?x=1\"\n".parse().unwrap();
    assert_eq!(spec_url(&config, Service::SolarQuery).unwrap(), "https://proxy.example.com/sn/solarquery/api-docs");
  }

  #[test]
  fn the_profile_used_gives_the_settings() {
    let (_home, files) = files(CREDENTIALS, CONFIG);
    let resolved = resolve(&files, Some("home"), None, None, env(&[]), no_prompt).unwrap();
    assert_eq!(service_url(&resolved.config, Service::SolarQuery), "https://query.example.com");
  }

  #[cfg(unix)]
  #[test]
  fn readable_credentials_are_noticed() {
    use std::os::unix::fs::PermissionsExt;
    let (_home, files) = files(CREDENTIALS, CONFIG);
    fs::set_permissions(&files.credentials_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(!readable_by_others(&files.credentials_path));
    fs::set_permissions(&files.credentials_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(readable_by_others(&files.credentials_path));
  }

  #[test]
  fn debug_redacts_the_secret() {
    let debug = format!("{:?}", Token { id: "id".into(), secret: "very-secret".into() });
    assert!(!debug.contains("very-secret"));
  }
}
