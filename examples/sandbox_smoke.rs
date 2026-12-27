//! Minimal manual Enable Banking Sandbox / Mock ASPSP smoke example.
//!
//! Reads credentials strictly from environment variables (never hardcode secrets!):
//! - `ENABLEBANKING_APP_ID`: Enable Banking Application UUID (`kid`)
//! - `ENABLEBANKING_PRIVATE_KEY_PATH`: Path to PKCS#8 or PKCS#1 RSA private key PEM
//! - `ENABLEBANKING_COUNTRY`: Optional 2-letter country code (default: `DE`)
//!
//! Run with:
//! ```bash
//! ENABLEBANKING_APP_ID="..." ENABLEBANKING_PRIVATE_KEY_PATH="./private.pem" \
//!   cargo run --example sandbox_smoke --features local-jwt
//! ```

use std::env;
use std::sync::Arc;

use rs_enablebanking::{
    ApplicationId, AspspsFilter, Client, CountryCode, LocalRsaTokenProvider, Service,
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let raw_app_id = env::var("ENABLEBANKING_APP_ID")
        .map_err(|_| "set ENABLEBANKING_APP_ID to your Enable Banking Application UUID")?;
    let key_path = env::var("ENABLEBANKING_PRIVATE_KEY_PATH")
        .map_err(|_| "set ENABLEBANKING_PRIVATE_KEY_PATH to your RSA private key PEM path")?;
    let country =
        CountryCode::new(env::var("ENABLEBANKING_COUNTRY").unwrap_or_else(|_| "DE".into()))?;

    let app_id = ApplicationId::new(raw_app_id)?;
    let provider = Arc::new(LocalRsaTokenProvider::from_pem_file(app_id, key_path)?);
    let client = Client::new(provider)?;

    let app = client.application().await?;
    println!(
        "Connected to Enable Banking application '{}' ({}, active={})",
        app.name, app.environment, app.active
    );

    let aspsps = client
        .aspsps(
            &AspspsFilter::new()
                .country(country.clone())
                .service(Service::Ais),
        )
        .await?;
    println!("Discovered {} AIS ASPSP(s) in {country}.", aspsps.len());
    for bank in aspsps.iter().take(5) {
        println!(
            "  - {} ({}) | max_validity={}d",
            bank.name,
            bank.country,
            bank.maximum_consent_validity / 86_400
        );
    }

    Ok(())
}
