//! Signing requests with a SolarNetwork security token: SNWS2, or RFC 9421 HTTP Message Signatures
//! with SolarNetwork's profile. A port of `sn-scalar-ui`'s `signing.ts`, and of the
//! `sn-api-core-js` builders it calls; the tests use their vectors.

use std::{collections::BTreeMap, time::SystemTime};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use openapi_tui::reqwest::{
  header::{HeaderName, HeaderValue, AUTHORIZATION, CONTENT_TYPE},
  Request, Url,
};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// RFC 3986 unreserved characters are left alone; everything else is percent-encoded.
const URI_ENCODE: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');

/// The prefix of SolarNetwork headers that must be signed.
const SN_HEADER_PREFIX: &str = "x-sn-";

/// The signing methods.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum SigningMethod {
  /// The SNWS2 `Authorization` scheme.
  Snws2,
  /// RFC 9421 HTTP Message Signatures, with a key derived from the secret and the date.
  Rfc9421,
  /// RFC 9421 HTTP Message Signatures, keyed with the token secret itself.
  #[value(name = "rfc9421-secret")]
  Rfc9421Secret,
}

impl SigningMethod {
  /// Every method, in the order the authentication popup offers them.
  pub const ALL: [SigningMethod; 3] = [Self::Snws2, Self::Rfc9421, Self::Rfc9421Secret];

  /// The name shown in the authentication popup.
  pub fn label(self) -> &'static str {
    match self {
      Self::Snws2 => "SNWS2",
      Self::Rfc9421 => "RFC 9421",
      Self::Rfc9421Secret => "RFC 9421 secret",
    }
  }

  /// The method with the given popup name.
  pub fn from_label(label: &str) -> Option<Self> {
    Self::ALL.into_iter().find(|method| method.label() == label)
  }
}

/// Security token credentials.
#[derive(Clone)]
pub struct TokenCredentials {
  pub token_id: String,
  pub secret: String,
  pub method: SigningMethod,
}

impl std::fmt::Debug for TokenCredentials {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("TokenCredentials")
      .field("token_id", &self.token_id)
      .field("secret", &"<redacted>")
      .field("method", &self.method)
      .finish()
  }
}

/// Test if a URL path has a `sec` segment, the rule SolarNet uses to declare token security.
pub fn is_secure_path(path: &str) -> bool {
  path.split('/').any(|s| s == "sec")
}

fn hmac(key: &[u8], message: &[u8]) -> Vec<u8> {
  let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
  mac.update(message);
  mac.finalize().into_bytes().to_vec()
}

fn uri_encode(s: &str) -> String {
  utf8_percent_encode(s, URI_ENCODE).to_string()
}

/// The host as signed: lower case, with the port only when it is not the scheme's default.
fn authority(url: &Url) -> String {
  let host = url.host_str().unwrap_or_default();
  match url.port() {
    Some(port) => format!("{host}:{port}"),
    None => host.to_string(),
  }
}

/// The SNWS2 signing key: `HMAC(HMAC("SNWS2" + secret, YYYYMMDD), "snws2_request")`.
pub fn snws2_signing_key(secret: &str, date: &DateTime<Utc>) -> Vec<u8> {
  derived_key("SNWS2", "snws2_request", secret, date)
}

fn derived_key(scheme: &str, request: &str, secret: &str, date: &DateTime<Utc>) -> Vec<u8> {
  let day = date.format("%Y%m%d").to_string();
  hmac(&hmac(format!("{scheme}{secret}").as_bytes(), day.as_bytes()), request.as_bytes())
}

/// The SNWS2 canonical query: parameters decoded as the server decodes them (`+` is a space),
/// sorted by name (values keep their order), and RFC 3986 encoded.
pub fn canonical_query(mut params: Vec<(String, String)>) -> String {
  params.sort_by(|a, b| a.0.cmp(&b.0));
  params.iter().map(|(k, v)| format!("{}={}", uri_encode(k), uri_encode(v))).collect::<Vec<_>>().join("&")
}

fn header_str(request: &Request, name: &str) -> Option<String> {
  request.headers().get(name).and_then(|v| v.to_str().ok()).map(|v| v.trim().to_string())
}

fn set_header(request: &mut Request, name: &str, value: &str) -> Result<(), String> {
  let name = HeaderName::try_from(name).map_err(|e| e.to_string())?;
  let value = HeaderValue::from_str(value).map_err(|e| e.to_string())?;
  request.headers_mut().insert(name, value);
  Ok(())
}

fn body_bytes(request: &Request) -> Result<Vec<u8>, String> {
  match request.body() {
    None => Ok(Vec::new()),
    Some(body) => body.as_bytes().map(|b| b.to_vec()).ok_or_else(|| "streamed request bodies cannot be signed".into()),
  }
}

fn sn_headers(request: &Request) -> Vec<(String, String)> {
  let mut result: Vec<(String, String)> = request
    .headers()
    .iter()
    .filter(|(n, _)| n.as_str().starts_with(SN_HEADER_PREFIX) && n.as_str() != "x-sn-date")
    .map(|(n, v)| (n.as_str().to_string(), v.to_str().unwrap_or_default().trim().to_string()))
    .collect();
  result.sort();
  result
}

/// Sign a request, adding the signature headers for the credentials' method.
pub fn sign(request: &mut Request, credentials: &TokenCredentials, now: SystemTime) -> Result<(), String> {
  let now: DateTime<Utc> = now.into();
  let content_type = header_str(request, CONTENT_TYPE.as_str());
  if content_type.as_deref().is_some_and(|ct| ct.to_ascii_lowercase().starts_with("multipart/")) {
    return Err("multipart request bodies cannot be signed".into());
  }
  let body = body_bytes(request)?;
  match credentials.method {
    SigningMethod::Snws2 => sign_snws2(request, credentials, &now, content_type, &body),
    SigningMethod::Rfc9421 => sign_rfc9421(request, credentials, &now, content_type, &body, true),
    SigningMethod::Rfc9421Secret => sign_rfc9421(request, credentials, &now, content_type, &body, false),
  }
}

fn sign_snws2(
  request: &mut Request,
  credentials: &TokenCredentials,
  now: &DateTime<Utc>,
  content_type: Option<String>,
  body: &[u8],
) -> Result<(), String> {
  let url = request.url().clone();
  let is_form =
    content_type.as_deref().is_some_and(|ct| ct.to_ascii_lowercase().starts_with("application/x-www-form-urlencoded"));
  let mut params: Vec<(String, String)> = url.query_pairs().into_owned().collect();
  if is_form && !body.is_empty() {
    // the server signs form parameters as request parameters, after any in the query
    params.extend(url::form_urlencoded::parse(body).into_owned());
  }

  let x_sn_date = now.format("%a, %d %b %Y %H:%M:%S GMT").to_string();
  let mut signed: BTreeMap<String, String> = BTreeMap::new();
  signed.insert("host".into(), authority(&url));
  signed.insert("x-sn-date".into(), x_sn_date.clone());
  if let Some(ct) = &content_type {
    signed.insert("content-type".into(), ct.clone());
  }
  if !body.is_empty() && !is_form {
    let digest = format!("sha-256={}", BASE64.encode(Sha256::digest(body)));
    set_header(request, "digest", &digest)?;
    signed.insert("digest".into(), digest);
  }
  for (name, value) in sn_headers(request) {
    signed.insert(name, value);
  }

  let names = signed.keys().cloned().collect::<Vec<_>>().join(";");
  let headers = signed.iter().map(|(k, v)| format!("{k}:{v}")).collect::<Vec<_>>().join("\n");
  let canonical = format!(
    "{}\n{}\n{}\n{}\n{}\n{}",
    request.method().as_str(),
    url.path(),
    canonical_query(params),
    headers,
    names,
    // a form body is signed as parameters, so like an empty body it has no digest of its own
    hex::encode(Sha256::digest(if is_form { &[][..] } else { body })),
  );
  let message = format!(
    "SNWS2-HMAC-SHA256\n{}\n{}",
    now.format("%Y%m%dT%H%M%SZ"),
    hex::encode(Sha256::digest(canonical.as_bytes()))
  );
  let signature = hex::encode(hmac(&snws2_signing_key(&credentials.secret, now), message.as_bytes()));

  set_header(request, "x-sn-date", &x_sn_date)?;
  set_header(
    request,
    AUTHORIZATION.as_str(),
    &format!("SNWS2 Credential={},SignedHeaders={names},Signature={signature}", credentials.token_id),
  )
}

fn sign_rfc9421(
  request: &mut Request,
  credentials: &TokenCredentials,
  now: &DateTime<Utc>,
  content_type: Option<String>,
  body: &[u8],
  derived: bool,
) -> Result<(), String> {
  let url = request.url().clone();
  let mut components: Vec<(String, String)> = vec![
    ("@method".into(), request.method().as_str().to_string()),
    ("@authority".into(), authority(&url)),
    ("@path".into(), url.path().to_string()),
  ];
  if let Some(query) = url.query() {
    components.push(("@query".into(), format!("?{query}")));
  }
  if let Some(ct) = content_type {
    components.push(("content-type".into(), ct));
  }
  if !body.is_empty() {
    let digest = format!("sha-256=:{}:", BASE64.encode(Sha256::digest(body)));
    set_header(request, "content-digest", &digest)?;
    components.push(("content-digest".into(), digest));
  }
  components.extend(sn_headers(request));

  let day = now.format("%Y%m%d").to_string();
  let key_id = if derived { format!("{}:{day}", credentials.token_id) } else { credentials.token_id.clone() };
  let covered = components.iter().map(|(n, _)| format!("\"{n}\"")).collect::<Vec<_>>().join(" ");
  let params = format!("({covered});created={};keyid=\"{key_id}\";tag=\"solarnetwork\"", now.timestamp());
  let mut base = components.iter().map(|(n, v)| format!("\"{n}\": {v}")).collect::<Vec<_>>();
  base.push(format!("\"@signature-params\": {params}"));
  let key = if derived {
    derived_key("SNWS3", "snws3_request", &credentials.secret, now)
  } else {
    credentials.secret.as_bytes().to_vec()
  };
  let signature = BASE64.encode(hmac(&key, base.join("\n").as_bytes()));

  set_header(request, "signature-input", &format!("sn={params}"))?;
  set_header(request, "signature", &format!("sn=:{signature}:"))
}

#[cfg(test)]
mod tests {
  use std::time::{Duration, UNIX_EPOCH};

  use openapi_tui::reqwest;

  use super::*;

  fn creds(token: &str, secret: &str, method: SigningMethod) -> TokenCredentials {
    TokenCredentials { token_id: token.into(), secret: secret.into(), method }
  }

  /// The `sn-api-core-js` SNWS2 test token.
  fn snws2_creds() -> TokenCredentials {
    creds("test-token-id", "test-token-secret", SigningMethod::Snws2)
  }

  /// The wiki's RFC 9421 worked example token.
  fn rfc9421_creds(method: SigningMethod) -> TokenCredentials {
    creds("12345678901234567890", "lsdjfpse9jfoeijfe09j", method)
  }

  fn get(url: &str) -> Request {
    reqwest::Client::new().get(url).build().unwrap()
  }

  fn with_body(method: reqwest::Method, url: &str, content_type: &str, body: &'static str) -> Request {
    reqwest::Client::new().request(method, url).header(CONTENT_TYPE, content_type).body(body).build().unwrap()
  }

  fn header(r: &Request, name: &str) -> String {
    r.headers().get(name).unwrap().to_str().unwrap().to_string()
  }

  /// Tue, 25 Apr 2017 14:30:00 GMT, the `sn-api-core-js` SNWS2 test date.
  fn snws2_date() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_493_130_600)
  }

  /// 2026-09-18, the wiki's RFC 9421 example date.
  fn rfc9421_date() -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(1_789_761_471)
  }

  const WIKI_URL: &str = "http://localhost:9082/solarquery/api/v1/sec/datum/stream/datum?nodeId=123&sourceId=meter";
  const JSON_BODY: &str = r#"{"nodeIds":[1,2],"sourceId":"meter"}"#;
  const JSON_DIGEST: &str = "gnCLOx7QUvg/XLGVEF5bv4Q4820NLCYmocMd/96NJOc=";

  // The wiki's and sn-api-core-js's vectors

  #[test]
  fn snws2_signing_key_matches_wiki() {
    let date: DateTime<Utc> = (UNIX_EPOCH + Duration::from_secs(1_483_228_800)).into(); // 2017-01-01
    assert_eq!(
      hex::encode(snws2_signing_key("ABC123", &date)),
      "1f96b28b651285e49d06989aebaee169fa67a5f6a07fb72a8325fce83b425ad6"
    );
  }

  #[test]
  fn snws2_known_signature() {
    let mut r = get("http://localhost/api/test");
    sign(&mut r, &snws2_creds(), snws2_date()).unwrap();
    assert_eq!(
      header(&r, "authorization"),
      "SNWS2 Credential=test-token-id,SignedHeaders=host;x-sn-date,Signature=c14fe9f67560fb9a37d2aa7c40b40c260a5936f999877e2469b8ddb1da7c0eb9"
    );
    assert_eq!(header(&r, "x-sn-date"), "Tue, 25 Apr 2017 14:30:00 GMT");
    assert!(r.headers().get("digest").is_none());
  }

  #[test]
  fn snws2_known_signature_https_default_port() {
    let mut r = get("https://data.solarnetwork.net/api/test");
    sign(&mut r, &snws2_creds(), snws2_date()).unwrap();
    assert_eq!(
      header(&r, "authorization"),
      "SNWS2 Credential=test-token-id,SignedHeaders=host;x-sn-date,Signature=e70f99fd237e74912ac594b70bda27a84c1d41c4a3c7050d80c729496c7bff1f"
    );
  }

  #[test]
  fn snws2_canonical_query_decoded_as_server() {
    let url = Url::parse("http://x/y?b=2&a=x%20y&a=z+w&c=p=q&flag&d=%2B%26").unwrap();
    assert_eq!(canonical_query(url.query_pairs().into_owned().collect()), "a=x%20y&a=z%20w&b=2&c=p%3Dq&d=%2B%26&flag=");
  }

  #[test]
  fn rfc9421_wiki_derived_key() {
    let mut r = get(WIKI_URL);
    sign(&mut r, &rfc9421_creds(SigningMethod::Rfc9421), rfc9421_date()).unwrap();
    assert_eq!(
      header(&r, "signature-input"),
      "sn=(\"@method\" \"@authority\" \"@path\" \"@query\");created=1789761471;keyid=\"12345678901234567890:20260918\";tag=\"solarnetwork\""
    );
    assert_eq!(header(&r, "signature"), "sn=:8gcZ/Rdd932qOF1Cm+hpu7M/hQQ92A3dCffFxtyTSWg=:");
  }

  #[test]
  fn rfc9421_wiki_token_secret() {
    let mut r = get(WIKI_URL);
    sign(&mut r, &rfc9421_creds(SigningMethod::Rfc9421Secret), rfc9421_date()).unwrap();
    assert_eq!(header(&r, "signature"), "sn=:yt00kJV0rsRBmP7Pu7C8J2f+avzPAAzv1vEGX+SrCd8=:");
  }

  // Bodies, headers and queries, with signatures from sn-scalar-ui's signing.ts

  #[test]
  fn snws2_json_body_gets_a_digest() {
    let url = "http://localhost:9082/solaruser/api/v1/sec/thing";
    let mut r = with_body(reqwest::Method::POST, url, "application/json", JSON_BODY);
    sign(&mut r, &snws2_creds(), snws2_date()).unwrap();
    assert_eq!(header(&r, "digest"), format!("sha-256={JSON_DIGEST}"));
    assert_eq!(
      header(&r, "authorization"),
      "SNWS2 Credential=test-token-id,SignedHeaders=content-type;digest;host;x-sn-date,Signature=2c127f93929455f9eb10e1b3f880bd48a185db59dd3c3df541356dedc445c5fd"
    );
    assert_eq!(r.body().and_then(|b| b.as_bytes()), Some(JSON_BODY.as_bytes()));
  }

  #[test]
  fn snws2_form_body_is_signed_as_parameters() {
    let url = "http://localhost:9082/solaruser/api/v1/sec/thing?a=1";
    let mut r =
      with_body(reqwest::Method::POST, url, "application/x-www-form-urlencoded; charset=UTF-8", "b=hello+world&a=2");
    sign(&mut r, &snws2_creds(), snws2_date()).unwrap();
    assert!(r.headers().get("digest").is_none());
    assert_eq!(
      header(&r, "authorization"),
      "SNWS2 Credential=test-token-id,SignedHeaders=content-type;host;x-sn-date,Signature=b77af94b8a8bfc1bab058cc72ee656da7f00915e2fe9230f26d2300c1c821f6d"
    );
  }

  #[test]
  fn snws2_signs_sn_headers_and_replaces_a_stale_date() {
    let mut r = reqwest::Client::new()
      .get("http://localhost:9082/solarquery/api/v1/sec/nodes")
      .header("x-sn-foo", "bar")
      .header("X-SN-Date", "stale")
      .build()
      .unwrap();
    sign(&mut r, &snws2_creds(), snws2_date()).unwrap();
    assert_eq!(
      header(&r, "authorization"),
      "SNWS2 Credential=test-token-id,SignedHeaders=host;x-sn-date;x-sn-foo,Signature=7af20f3afa01efe395c301f47f7a78c61e39a38415d87a4648a2792cb5de01ff"
    );
    assert_eq!(r.headers().get_all("x-sn-date").iter().collect::<Vec<_>>(), ["Tue, 25 Apr 2017 14:30:00 GMT"]);
  }

  #[test]
  fn rfc9421_json_body_gets_a_content_digest() {
    let url = "http://localhost:9082/solaruser/api/v1/sec/thing";
    let mut r = with_body(reqwest::Method::PUT, url, "application/json", JSON_BODY);
    sign(&mut r, &rfc9421_creds(SigningMethod::Rfc9421), rfc9421_date()).unwrap();
    assert_eq!(header(&r, "content-digest"), format!("sha-256=:{JSON_DIGEST}:"));
    assert_eq!(
      header(&r, "signature-input"),
      "sn=(\"@method\" \"@authority\" \"@path\" \"content-type\" \"content-digest\");created=1789761471;keyid=\"12345678901234567890:20260918\";tag=\"solarnetwork\""
    );
    assert_eq!(header(&r, "signature"), "sn=:mjj6r6lpVKwh9p4rWC8pBt6L5yiuvzUy5JVoZA8vyy0=:");
    assert!(r.headers().get("digest").is_none());
  }

  #[test]
  fn rfc9421_form_body_gets_a_content_digest() {
    let url = "http://localhost:9082/solaruser/api/v1/sec/thing";
    let mut r = with_body(reqwest::Method::POST, url, "application/x-www-form-urlencoded", "b=hello+world&a=2");
    sign(&mut r, &rfc9421_creds(SigningMethod::Rfc9421), rfc9421_date()).unwrap();
    assert_eq!(header(&r, "content-digest"), "sha-256=:lsMx3TjpVVsj/xgsZ8BcmDXOdPiKiYjmF5OraV1ukwA=:");
    assert_eq!(header(&r, "signature"), "sn=:Qd9OMOcNXAd03t2FonYy6+iqg31P/WAaa50U3keZyMw=:");
  }

  #[test]
  fn rfc9421_signs_sn_headers() {
    let mut r = reqwest::Client::new()
      .get("http://localhost:9082/solarquery/api/v1/sec/nodes")
      .header("X-SN-Foo", "bar")
      .build()
      .unwrap();
    sign(&mut r, &rfc9421_creds(SigningMethod::Rfc9421), rfc9421_date()).unwrap();
    assert_eq!(
      header(&r, "signature-input"),
      "sn=(\"@method\" \"@authority\" \"@path\" \"x-sn-foo\");created=1789761471;keyid=\"12345678901234567890:20260918\";tag=\"solarnetwork\""
    );
    assert_eq!(header(&r, "signature"), "sn=:a3DBjmogP6OubTzvJiljkMc4WRyYS95T0ZkCR2XLgvg=:");
  }

  #[test]
  fn rfc9421_covers_the_query_as_sent() {
    let mut r = get("http://localhost:9082/solarquery/api/v1/sec/datum/mostRecent?nodeIds=901%2C902&sourceIds=a+b");
    sign(&mut r, &rfc9421_creds(SigningMethod::Rfc9421Secret), rfc9421_date()).unwrap();
    assert_eq!(
      header(&r, "signature-input"),
      "sn=(\"@method\" \"@authority\" \"@path\" \"@query\");created=1789761471;keyid=\"12345678901234567890\";tag=\"solarnetwork\""
    );
    assert_eq!(header(&r, "signature"), "sn=:UkE+UzZrj0AP9OLWyMmfSGdX93POzAcSykHPm0xlqZ8=:");
  }

  #[test]
  fn multipart_bodies_are_refused() {
    let url = "http://localhost:9082/solaruser/api/v1/sec/thing";
    let mut r = with_body(reqwest::Method::POST, url, "multipart/form-data; boundary=x", "--x--");
    assert!(sign(&mut r, &snws2_creds(), snws2_date()).unwrap_err().contains("multipart"));
  }

  // Rules and helpers

  #[test]
  fn secure_path_rule() {
    assert!(is_secure_path("/solarquery/api/v1/sec/nodes"));
    assert!(!is_secure_path("/solarquery/api/v1/pub/datum/list"));
    assert!(!is_secure_path("/solarquery/api/v1/secure/x"));
  }

  #[test]
  fn method_labels_round_trip() {
    for method in SigningMethod::ALL {
      assert_eq!(SigningMethod::from_label(method.label()), Some(method));
    }
    assert_eq!(SigningMethod::from_label("other"), None);
  }

  #[test]
  fn debug_redacts_secret() {
    let s = format!("{:?}", creds("t", "very-secret", SigningMethod::Snws2));
    assert!(!s.contains("very-secret"));
  }
}
