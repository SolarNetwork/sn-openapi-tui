//! The program's own names and folders, in place of openapi-tui's (D13 of the plan): its
//! configuration in `~/.config/sn-api-explorer`, its data and log in
//! `~/.local/share/sn-api-explorer`, and `SN_API_EXPLORER_*` environment variables.

use std::path::{Path, PathBuf};

use openapi_tui::utils::AppIdentity;

/// The program's name, for its folders and log file.
pub const NAME: &str = "sn-api-explorer";

/// The prefix of the program's environment variables, such as `SN_API_EXPLORER_LOGLEVEL`.
pub const ENV_PREFIX: &str = "SN_API_EXPLORER";

/// The user's home directory.
pub fn home_dir() -> Option<PathBuf> {
  directories::BaseDirs::new().map(|dirs| dirs.home_dir().to_path_buf())
}

/// The names and folders to run openapi-tui with.
pub fn app_identity(home: Option<&Path>, env: impl Fn(&str) -> Option<String>) -> AppIdentity {
  let (config_dir, data_dir) = folders(home, env);
  AppIdentity {
    name: NAME.into(),
    version: env!("CARGO_PKG_VERSION").into(),
    env_prefix: ENV_PREFIX.into(),
    config_dir,
    data_dir,
    bug_report_url: format!("{}/issues", env!("CARGO_PKG_REPOSITORY")),
  }
}

/// The configuration and data folders. On Linux and macOS these follow the XDG base directories,
/// as the `~/.config` convention of command-line tools: `$XDG_CONFIG_HOME/sn-api-explorer`, by
/// default `~/.config/sn-api-explorer`, and `$XDG_DATA_HOME/sn-api-explorer`, by default
/// `~/.local/share/sn-api-explorer`.
#[cfg(not(windows))]
fn folders(home: Option<&Path>, env: impl Fn(&str) -> Option<String>) -> (Option<PathBuf>, Option<PathBuf>) {
  // the XDG specification ignores a relative path
  let xdg = |name: &str, default: &str| {
    env(name)
      .map(PathBuf::from)
      .filter(|path| path.is_absolute())
      .or_else(|| home.map(|home| home.join(default)))
      .map(|base| base.join(NAME))
  };
  (xdg("XDG_CONFIG_HOME", ".config"), xdg("XDG_DATA_HOME", ".local/share"))
}

/// The configuration and data folders: on Windows, the usual places under `%APPDATA%` and
/// `%LOCALAPPDATA%`, as `SolarNetwork\sn-api-explorer`.
#[cfg(windows)]
fn folders(_home: Option<&Path>, _env: impl Fn(&str) -> Option<String>) -> (Option<PathBuf>, Option<PathBuf>) {
  match directories::ProjectDirs::from("net", "SolarNetwork", NAME) {
    Some(dirs) => (Some(dirs.config_dir().to_path_buf()), Some(dirs.data_local_dir().to_path_buf())),
    None => (None, None),
  }
}

#[cfg(all(test, not(windows)))]
mod tests {
  use super::*;

  #[test]
  fn folders_default_to_the_home_directory() {
    let identity = app_identity(Some(Path::new("/home/alice")), |_| None);
    assert_eq!(identity.config_dir, Some(PathBuf::from("/home/alice/.config/sn-api-explorer")));
    assert_eq!(identity.data_dir, Some(PathBuf::from("/home/alice/.local/share/sn-api-explorer")));
    assert_eq!(identity.env_var("LOGLEVEL"), "SN_API_EXPLORER_LOGLEVEL");
    assert_eq!(identity.bug_report_url, "https://github.com/SolarNetwork/sn-openapi-tui/issues");
  }

  #[test]
  fn folders_follow_xdg_variables() {
    let env = |name: &str| match name {
      "XDG_CONFIG_HOME" => Some("/cfg".to_string()),
      "XDG_DATA_HOME" => Some("relative/data".to_string()),
      _ => None,
    };
    let identity = app_identity(Some(Path::new("/home/alice")), env);
    assert_eq!(identity.config_dir, Some(PathBuf::from("/cfg/sn-api-explorer")));
    assert_eq!(identity.data_dir, Some(PathBuf::from("/home/alice/.local/share/sn-api-explorer")));
  }
}
