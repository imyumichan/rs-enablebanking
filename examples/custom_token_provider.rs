//! Example demonstrating a custom async `TokenProvider` (e.g., AWS KMS, GCP KMS, HSM, or
//! server-side signing broker) without compiling the `local-jwt` feature.
//!
//! Compile-check with:
//! ```bash
//! cargo check --example custom_token_provider
//! ```

use std::sync::Arc;

use rs_enablebanking::{AuthTokenError, BearerToken, BoxFuture, Client, TokenProvider};

/// Placeholder signing-broker provider showing how distributed mobile/desktop apps or
/// multi-tenant SaaS services supply short-lived RS256 Bearer JWTs without local PEM files.
struct SigningBrokerTokenProvider {
    broker_endpoint: String,
}

impl SigningBrokerTokenProvider {
    fn new(broker_endpoint: impl Into<String>) -> Self {
        Self {
            broker_endpoint: broker_endpoint.into(),
        }
    }
}

impl TokenProvider for SigningBrokerTokenProvider {
    fn bearer_token<'a>(
        &'a self,
    ) -> BoxFuture<'a, std::result::Result<BearerToken, AuthTokenError>> {
        let endpoint = self.broker_endpoint.clone();
        Box::pin(async move {
            // In production, call your authenticated signing broker or Cloud KMS here.
            Err(AuthTokenError::Provider(format!(
                "replace stub with real HTTP/KMS call to {endpoint}"
            )))
        })
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let provider = Arc::new(SigningBrokerTokenProvider::new(
        "https://signer.example.test/v1/enablebanking-jwt",
    ));
    let _client = Client::new(provider)?;
    println!("Constructed Client backed by custom async TokenProvider (no local PEM key).");
    Ok(())
}
