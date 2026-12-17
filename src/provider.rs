//! The SolarNetwork security scheme, as an openapi-tui auth provider: it signs requests by the
//! same rules as the SolarNetwork API sites.

use std::time::SystemTime;

use color_eyre::eyre::{eyre, Result};
use openapi_tui::{
  auth::{AuthField, AuthProvider, AuthValues},
  reqwest::{Request, Url},
  serde_yaml,
};
use toml::Table;

use crate::{
  credentials::{self, Service, Token},
  signing::{self, SigningMethod, TokenCredentials},
};

const TOKEN: &str = "token";
const SECRET: &str = "secret";
const METHOD: &str = "method";

/// Signs requests for SolarNetwork's `SNWS2` security scheme.
pub struct SolarNetworkAuth {
  token: Option<Token>,
  method: SigningMethod,
  signing_origins: Vec<String>,
}

impl SolarNetworkAuth {
  /// A provider that starts with `token`, if any, signs with `method` unless the popup changes it,
  /// and signs only for `signing_origins`.
  pub fn new(token: Option<Token>, method: SigningMethod, signing_origins: Vec<String>) -> Self {
    Self { token, method, signing_origins }
  }
}

impl AuthProvider for SolarNetworkAuth {
  fn handles(&self, _name: &str, scheme: &serde_yaml::Value) -> bool {
    scheme["type"].as_str() == Some("http")
      && scheme["scheme"].as_str().is_some_and(|scheme| scheme.eq_ignore_ascii_case("SNWS2"))
  }

  fn label(&self) -> String {
    "SolarNetwork token".into()
  }

  fn fields(&self) -> Vec<AuthField> {
    // the method given on the command line comes first, so it is the default
    let mut methods = vec![self.method.label()];
    methods.extend(SigningMethod::ALL.into_iter().filter(|method| *method != self.method).map(SigningMethod::label));
    vec![
      AuthField::text(TOKEN, "token ID"),
      AuthField::secret(SECRET, "secret"),
      AuthField::choice(METHOD, "method", &methods),
    ]
  }

  fn initial_values(&self) -> AuthValues {
    match &self.token {
      Some(token) => [(TOKEN.to_string(), token.id.clone()), (SECRET.to_string(), token.secret.clone())].into(),
      None => AuthValues::new(),
    }
  }

  /// Sign a request by the SolarNetwork API sites' rules: only a URL with a `sec` path segment is
  /// signed, so `pub` URLs go out as they are, and only for a known origin, so that a token is not
  /// sent somewhere it was not meant for.
  fn apply(&self, request: &mut Request, values: &AuthValues) -> Result<(), String> {
    if !signing::is_secure_path(request.url().path()) {
      return Ok(());
    }
    if !self.signing_origins.contains(&request.url().origin().ascii_serialization()) {
      let host = request.url().host_str().unwrap_or_default();
      return Err(format!("{host} is not a signing origin; add it with --sign-origin"));
    }
    let (Some(token_id), Some(secret)) = (values.get(TOKEN), values.get(SECRET)) else {
      return Ok(());
    };
    let method = values.get(METHOD).and_then(|label| SigningMethod::from_label(label)).unwrap_or(self.method);
    log::debug!("signing {} {} with {}", request.method(), request.url().path(), method.label());
    let credentials = TokenCredentials { token_id: token_id.clone(), secret: secret.clone(), method };
    signing::sign(request, &credentials, SystemTime::now())
  }
}

/// The origins that may receive signed requests:
///
/// - SolarNetwork's, `https://data.solarnetwork.net`;
/// - the spec's, when it comes from a URL;
/// - the profile's service URLs;
/// - any given with `--sign-origin`.
pub fn signing_origins(spec_input: &str, config: &Table, extra: &[String]) -> Result<Vec<String>> {
  let mut origins = vec![];
  let mut add = |origin: String| {
    if !origins.contains(&origin) {
      origins.push(origin);
    }
  };
  add(origin_of(credentials::DEFAULT_SERVICE_URL).expect("a valid URL"));
  if let Some(origin) = Url::parse(spec_input).ok().filter(|url| url.origin().is_tuple()) {
    add(origin.origin().ascii_serialization());
  }
  for service in Service::ALL {
    if let Some(origin) = origin_of(&credentials::service_url(config, service)) {
      add(origin);
    }
  }
  for origin in extra {
    add(
      origin_of(origin).ok_or_else(|| eyre!("--sign-origin {origin} is not an origin, such as https://example.com"))?,
    );
  }
  Ok(origins)
}

fn origin_of(url: &str) -> Option<String> {
  let origin = Url::parse(url).ok()?.origin();
  origin.is_tuple().then(|| origin.ascii_serialization())
}

#[cfg(test)]
mod tests {
  use openapi_tui::reqwest;

  use super::*;

  const ORIGIN: &str = "http://localhost:9082";

  fn provider(method: SigningMethod) -> SolarNetworkAuth {
    SolarNetworkAuth::new(Some(Token { id: "id".into(), secret: "secret".into() }), method, vec![ORIGIN.into()])
  }

  fn get(url: &str) -> Request {
    reqwest::Client::new().get(url).build().unwrap()
  }

  fn values(provider: &SolarNetworkAuth, method: Option<&str>) -> AuthValues {
    let mut values = provider.initial_values();
    if let Some(method) = method {
      values.insert(METHOD.into(), method.into());
    }
    values
  }

  #[test]
  fn handles_the_snws2_scheme() {
    let provider = provider(SigningMethod::Snws2);
    let scheme = |yaml: &str| serde_yaml::from_str::<serde_yaml::Value>(yaml).unwrap();
    assert!(provider.handles("SolarNetworkToken", &scheme("{ type: http, scheme: SNWS2 }")));
    assert!(provider.handles("x", &scheme("{ type: http, scheme: snws2 }")));
    assert!(!provider.handles("x", &scheme("{ type: http, scheme: bearer }")));
    assert!(!provider.handles("x", &scheme("{ type: apiKey, name: SNWS2, in: header }")));
  }

  #[test]
  fn the_given_method_is_the_default_choice() {
    let fields = provider(SigningMethod::Rfc9421).fields();
    assert_eq!(fields[2].value(None), Some("RFC 9421"));
  }

  #[test]
  fn secure_paths_are_signed_with_the_chosen_method() {
    let provider = provider(SigningMethod::Snws2);
    let mut request = get("http://localhost:9082/solarquery/api/v1/sec/nodes");
    provider.apply(&mut request, &values(&provider, Some("SNWS2"))).unwrap();
    assert!(request.headers()["authorization"].to_str().unwrap().starts_with("SNWS2 Credential=id,"));

    let mut request = get("http://localhost:9082/solarquery/api/v1/sec/nodes");
    provider.apply(&mut request, &values(&provider, Some("RFC 9421 secret"))).unwrap();
    assert!(request.headers()["signature-input"].to_str().unwrap().contains("keyid=\"id\""));
    assert!(request.headers().get("authorization").is_none());
  }

  #[test]
  fn public_paths_go_out_unsigned() {
    let provider = provider(SigningMethod::Snws2);
    let mut request = get("http://localhost:9082/solarquery/api/v1/pub/datum/mostRecent?nodeId=1");
    provider.apply(&mut request, &values(&provider, None)).unwrap();
    assert!(request.headers().is_empty());
  }

  #[test]
  fn other_origins_are_refused() {
    let provider = provider(SigningMethod::Snws2);
    for url in ["http://example.com/solarquery/api/v1/sec/nodes", "http://localhost:9083/solarquery/api/v1/sec/nodes"] {
      let mut request = get(url);
      let error = provider.apply(&mut request, &values(&provider, None)).unwrap_err();
      assert!(error.contains("is not a signing origin"), "{error}");
      assert!(request.headers().is_empty());
    }
  }

  #[test]
  fn signing_origins_come_from_the_spec_the_profile_and_options() {
    let config: Table =
      "[service-urls]\nsolarquery = \"http://localhost:9082\"\nsolaruser = \"http://localhost:9081/x\"\n"
        .parse()
        .unwrap();
    let origins =
      signing_origins("https://spec.example.com/api-docs", &config, &["https://extra.example.com:8443/".into()])
        .unwrap();
    assert_eq!(
      origins,
      [
        "https://data.solarnetwork.net",
        "https://spec.example.com",
        "http://localhost:9082",
        "http://localhost:9081",
        "https://extra.example.com:8443",
      ]
    );
    let origins = signing_origins("spec.json", &Table::new(), &[]).unwrap();
    assert_eq!(origins, ["https://data.solarnetwork.net"]);
    assert!(signing_origins("spec.json", &Table::new(), &["localhost".into()]).is_err());
  }
}
