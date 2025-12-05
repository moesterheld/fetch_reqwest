use log::{debug, error, info};
use reqwest::{
    header::{HeaderMap, HeaderName},
    Client, Proxy, Identity,
};

mod error;
mod options;
mod random;
mod response;

pub use error::Error;
pub use options::FetchOptions;
pub use response::FetchResponse;

pub type FetchResponseResult = Result<FetchResponse, Error>;

fn build_proxy() -> Option<Proxy> {
    let url = std::env::var("http_proxy")
        .or_else(|_| std::env::var("https_proxy"))
        .ok()?;
    Proxy::https(url).ok()
}

fn build_cert_auth() -> Option<Identity> {
    let cert_path = std::env::var("CLIENT_CERT_PATH").ok();
    let key_path = std::env::var("PRIVATE_KEY_PATH").ok();

    info!("Attempting mTLS using files");

    if let (Some(cert_p), Some(key_p)) = (&cert_path, &key_path) {
        info!("Attempting mTLS using files: Cert={}, Key={}", cert_p, key_p);

        // Read file contents
        let cert_bytes = std::fs::read(cert_p)
            .map_err(|e| error!("Failed to read client certificate file {}: {}", cert_p, e))
            .ok()?;
        let key_bytes = std::fs::read(key_p)
            .map_err(|e| error!("Failed to read private key file {}: {}", key_p, e))
            .ok()?;
        create_identity(cert_bytes, key_bytes)
    } else {
        None
    }
}

fn create_identity(cert_bytes: Vec<u8>, key_bytes: Vec<u8>) -> Option<Identity> {
    // NOTE ON ENCRYPTED KEYS:
    // If your private key file is encrypted, it MUST be decrypted here using the
    // key_password before being passed to from_pem.
    // This example assumes the key is UNENCRYPTED or handled externally.

    // Concatenate the certificate and private key into a single buffer expected by from_pem
    let mut identity_bundle = cert_bytes.to_vec();
    identity_bundle.extend_from_slice(b"\n");
    identity_bundle.extend_from_slice(&key_bytes.to_vec());

    Identity::from_pem(&identity_bundle)
        .map_err(|e| error!("Failed to create PEM identity from files. Ensure files are correctly PEM formatted and key is unencrypted: {}", e))
        .ok()
}

pub async fn fetch<U>(resource: U, init: Option<FetchOptions>) -> FetchResponseResult
where
    U: reqwest::IntoUrl + std::fmt::Debug,
{
    let mut client_builder = Client::builder()
        .danger_accept_invalid_certs(true)
        .use_rustls_tls();

    if let Some(proxy) = build_proxy() {
        client_builder = client_builder.proxy(proxy);
    }

    if let Some(identity) = build_cert_auth() {
        client_builder = client_builder.identity(identity);
    }

    let init = init.unwrap_or_default();

    let mut headers = HeaderMap::new();
    const CERT_HEADER: &'static str = "X-Client-Certificate";
    const KEY_HEADER: &'static str = "X-Private-Key";
    if let (Some(cert), Some(key)) = (init.headers.get(CERT_HEADER), init.headers.get(KEY_HEADER)) {
        if let Some(identity) = create_identity(cert.as_bytes().to_vec(), key.as_bytes().to_vec()) {
            client_builder = client_builder.identity(identity);
        }
    }
    let client = client_builder.build()?;

    for (name, value) in &init.headers {
        if name != CERT_HEADER && name != KEY_HEADER {
            headers.insert(HeaderName::from_bytes(name.as_bytes())?, value.parse()?);
        }
    }
    let method = init.reqwest_method();
    let request = client
        .request(method, resource)
        .headers(headers)
        .body(init.body.unwrap_or_default())
        .build()?;

    let req_id = random::random_string(12).to_lowercase();
    let request_url = request.url().to_string();

    info!("[{}] {} {}", req_id, request.method(), request_url);
    let response = client.execute(request).await?;
    info!("[{}] {}", req_id, response.status());

    let fetch_response = FetchResponse::from_response(response).await?;

    if fetch_response.ok {
        debug!("[{}] {}", req_id, fetch_response.text);
    } else {
        error!("[{}] {}", req_id, fetch_response.text);
    }

    Ok(fetch_response)
}
