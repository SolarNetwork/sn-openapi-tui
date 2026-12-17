//! The command line. The credential options are `s10k`'s, so a set-up for one works for both.
// The doc comments are also the help text, so URLs in them stay plain.
#![allow(rustdoc::bare_urls)]

use clap::Parser;

use crate::{credentials::Service, signing::SigningMethod};

#[derive(Parser, Debug)]
#[command(
  name = "sn-api-explorer",
  version = version(),
  about = "Explore the SolarNetwork API in the terminal, with requests signed by a SolarNetwork token.",
  after_help = "The token comes from, in order: --profile; --token and --secret; the SN_TOKEN_ID and \
                SN_TOKEN_SECRET environment variables; the default profile in ~/.s10k/credentials. \
                Without one, requests are sent unsigned."
)]
pub struct Cli {
  /// The s10k profile to sign with, from ~/.s10k/credentials. Its ~/.s10k/config settings choose
  /// the service URLs
  #[arg(short = 'P', long, value_name = "NAME")]
  pub profile: Option<String>,

  /// The token ID to sign with, if --profile is not used
  #[arg(short = 'u', long = "token", value_name = "ID")]
  pub token: Option<String>,

  /// The token secret, if --profile is not used. Give the option without a value to be asked for
  /// the secret, which keeps it out of the shell's history
  #[arg(short = 'p', long = "secret", value_name = "SECRET", num_args = 0..=1, default_missing_value = "")]
  pub secret: Option<String>,

  /// How to sign requests
  #[arg(long, value_enum, default_value_t = SigningMethod::Snws2)]
  pub sign: SigningMethod,

  /// Another origin that may receive signed requests, such as https://example.com. Can be repeated
  #[arg(long = "sign-origin", value_name = "ORIGIN")]
  pub sign_origins: Vec<String>,

  /// The service whose OpenAPI spec to open
  #[arg(long, value_enum, default_value_t = Service::SolarQuery)]
  pub service: Service,

  /// Another OpenAPI spec to open, from a file or URL, in place of the service's
  #[arg(short = 'i', long, value_name = "PATH or URL")]
  pub input: Option<String>,

  /// A header to send with every request, as "Name: Value". Can be repeated
  #[arg(short = 'H', long = "header", value_name = "NAME: VALUE")]
  pub headers: Vec<String>,
}

/// The version, with openapi-tui's and the folders in use. Call it after setting the identity.
fn version() -> String {
  let openapi_tui = openapi_tui::utils::version();
  let openapi_tui_version = openapi_tui.lines().next().unwrap_or_default();
  format!(
    "{}\nopenapi-tui {openapi_tui_version}\nConfig directory: {}\nData directory: {}",
    env!("CARGO_PKG_VERSION"),
    openapi_tui::utils::get_config_dir().display(),
    openapi_tui::utils::get_data_dir().display(),
  )
}

/// A header option, `Name: Value`, as a pair.
pub fn parse_header(raw: &str) -> Result<(String, String), String> {
  let (name, value) = raw.split_once(':').ok_or_else(|| format!("invalid header {raw:?}: expected \"Name: Value\""))?;
  let name = name.trim();
  if name.is_empty() {
    return Err(format!("invalid header {raw:?}: the name is empty"));
  }
  Ok((name.to_string(), value.trim().to_string()))
}

#[cfg(test)]
mod tests {
  use clap::CommandFactory;

  use super::*;

  fn parse(args: &[&str]) -> Cli {
    Cli::try_parse_from(std::iter::once("sn-api-explorer").chain(args.iter().copied())).unwrap()
  }

  #[test]
  fn the_command_is_well_formed() {
    Cli::command().debug_assert();
  }

  #[test]
  fn defaults() {
    let cli = parse(&[]);
    assert_eq!((cli.profile, cli.token, cli.secret, cli.input), (None, None, None, None));
    assert_eq!(cli.sign, SigningMethod::Snws2);
    assert_eq!(cli.service, Service::SolarQuery);
  }

  #[test]
  fn s10k_credential_options() {
    let cli = parse(&["-P", "home"]);
    assert_eq!(cli.profile.as_deref(), Some("home"));
    let cli = parse(&["-u", "ID", "-p", "SECRET"]);
    assert_eq!((cli.token.as_deref(), cli.secret.as_deref()), (Some("ID"), Some("SECRET")));
    let cli = parse(&["--token=ID", "--secret=SECRET"]);
    assert_eq!((cli.token.as_deref(), cli.secret.as_deref()), (Some("ID"), Some("SECRET")));
  }

  #[test]
  fn a_secret_option_without_a_value_asks_for_it() {
    assert_eq!(parse(&["-u", "ID", "-p"]).secret.as_deref(), Some(""));
    let cli = parse(&["-u", "ID", "-p", "--sign", "rfc9421"]);
    assert_eq!((cli.secret.as_deref(), cli.sign), (Some(""), SigningMethod::Rfc9421));
  }

  #[test]
  fn signing_and_service_options() {
    let cli = parse(&[
      "--sign",
      "rfc9421-secret",
      "--service",
      "solaruser",
      "--sign-origin",
      "https://a",
      "--sign-origin",
      "https://b",
    ]);
    assert_eq!(cli.sign, SigningMethod::Rfc9421Secret);
    assert_eq!(cli.service, Service::SolarUser);
    assert_eq!(cli.sign_origins, ["https://a", "https://b"]);
    assert!(Cli::try_parse_from(["sn-api-explorer", "--service", "solarflux"]).is_err());
  }

  #[test]
  fn headers() {
    assert_eq!(parse_header("X-Test: a: b").unwrap(), ("X-Test".to_string(), "a: b".to_string()));
    assert!(parse_header("no colon").is_err());
    assert!(parse_header(": value").is_err());
  }
}
