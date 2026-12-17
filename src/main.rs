//! `sn-api-explorer`: explore the SolarNetwork API in the terminal, with requests signed by a
//! SolarNetwork token. It runs openapi-tui, with a provider for SolarNetwork's security scheme,
//! and takes credentials as `s10k` does.

mod cli;
mod credentials;
mod identity;
mod provider;
mod signing;

use std::{env, sync::Arc};

use clap::Parser;
use color_eyre::eyre::{eyre, Result};
use openapi_tui::{app::App, utils};

#[tokio::main]
async fn main() {
  if let Err(e) = run().await {
    eprintln!("{}: {e:#}", identity::NAME);
    std::process::exit(1);
  }
}

async fn run() -> Result<()> {
  let home = identity::home_dir();
  // first, before anything in openapi-tui takes its own names
  utils::set_identity(identity::app_identity(home.as_deref(), |name| env::var(name).ok()))?;
  let cli = cli::Cli::parse();

  let files = home.as_deref().map(credentials::S10kFiles::load).unwrap_or_default();
  let mut warnings = files.warnings.clone();
  if credentials::readable_by_others(&files.credentials_path) {
    warnings.push(format!(
      "other users can read {}; see https://solarnetwork.github.io/sn-cli/profiles/",
      files.credentials_path.display()
    ));
  }
  // on the terminal, where they show again once the program ends, and later in the log
  for warning in &warnings {
    eprintln!("{}: warning: {warning}", identity::NAME);
  }
  let resolved = credentials::resolve(
    &files,
    cli.profile.as_deref(),
    cli.token.as_deref(),
    cli.secret.as_deref(),
    |name| env::var(name).ok(),
    || rpassword::prompt_password("SolarNetwork token secret: ").map_err(|e| eyre!("cannot read the secret: {e}")),
  )?;
  let input = match &cli.input {
    Some(input) => input.clone(),
    None => credentials::spec_url(&resolved.config, cli.service)?,
  };
  let signing_origins = provider::signing_origins(&input, &resolved.config, &cli.sign_origins)?;
  let headers =
    cli.headers.iter().map(|header| cli::parse_header(header).map_err(|e| eyre!(e))).collect::<Result<_>>()?;

  utils::initialize_logging()?;
  utils::initialize_panic_handler()?;
  for warning in &warnings {
    log::warn!("{warning}");
  }
  match &resolved.token {
    Some((_, source)) => log::info!("signing with the token from {source}, by {}", cli.sign.label()),
    None => log::info!("no token: requests are sent unsigned"),
  }
  log::info!("opening {input}; signing for {}", signing_origins.join(", "));

  let auth = provider::SolarNetworkAuth::new(resolved.token.map(|(token, _)| token), cli.sign, signing_origins);
  let mut app = App::new(input, headers).await?;
  app.state.register_auth_providers(&[Arc::new(auth)]);
  app.run().await
}
