//! PSD2 Payment Services User (`Psu-*`) header container and all-or-nothing validator.
//!
//! Enable Banking enforces an all-or-nothing PSD2 rule on account-data requests:
//! - **Background mode** ([`PsuMode::Background`]): send **zero** `Psu-*` headers
//!   ([`PsuHeaders::background()`]); subject to the ASPSP's ~4/day background quota.
//! - **Online mode** ([`PsuMode::Online`]): when **any** `Psu-*` header is present, the
//!   caller must supply **every** header listed in `AspspData.required_psu_headers`, or
//!   Enable Banking rejects the request with `422 PSU_HEADER_NOT_PROVIDED`.

use std::fmt;

use crate::error::{Error, Result};
use crate::models::aspsp::AspspData;

/// Canonical header name for the PSU IP address (`Psu-Ip-Address`).
pub const PSU_IP_ADDRESS: &str = "Psu-Ip-Address";
/// Canonical header name for the PSU user agent (`Psu-User-Agent`).
pub const PSU_USER_AGENT: &str = "Psu-User-Agent";
/// Canonical header name for the PSU referer (`Psu-Referer`).
pub const PSU_REFERER: &str = "Psu-Referer";
/// Canonical header name for the PSU `Accept` header (`Psu-Accept`).
pub const PSU_ACCEPT: &str = "Psu-Accept";
/// Canonical header name for the PSU `Accept-Charset` header (`Psu-Accept-Charset`).
pub const PSU_ACCEPT_CHARSET: &str = "Psu-Accept-Charset";
/// Canonical header name for the PSU `Accept-Encoding` header (`Psu-Accept-Encoding`).
pub const PSU_ACCEPT_ENCODING: &str = "Psu-Accept-Encoding";
/// Canonical header name for the PSU `Accept-Language` header (`Psu-Accept-Language`).
pub const PSU_ACCEPT_LANGUAGE: &str = "Psu-Accept-Language";
/// Canonical header name for the PSU geographic location (`Psu-Geo-Location`).
pub const PSU_GEO_LOCATION: &str = "Psu-Geo-Location";

/// Complete list of all 8 canonical PSD2 `Psu-*` header names supported by [`PsuHeaders`].
pub const ALL_PSU_HEADERS: &[&str] = &[
    PSU_IP_ADDRESS,
    PSU_USER_AGENT,
    PSU_REFERER,
    PSU_ACCEPT,
    PSU_ACCEPT_CHARSET,
    PSU_ACCEPT_ENCODING,
    PSU_ACCEPT_LANGUAGE,
    PSU_GEO_LOCATION,
];

/// Effective PSD2 access mode determined from a [`PsuHeaders`] container.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PsuMode {
    /// No `Psu-*` headers sent (unattended background sync; subject to daily quota).
    Background,
    /// Full required `Psu-*` header set sent (user-present online session).
    Online,
}

/// Validated container for Enable Banking's 8 PSD2 `Psu-*` HTTP headers.
///
/// Redacts all header values in [`fmt::Debug`] (emitting only the names of present
/// headers) so IP addresses, user agents, and geographic coordinates never leak into logs.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PsuHeaders {
    ip_address: Option<String>,
    user_agent: Option<String>,
    referer: Option<String>,
    accept: Option<String>,
    accept_charset: Option<String>,
    accept_encoding: Option<String>,
    accept_language: Option<String>,
    geo_location: Option<String>,
}

impl PsuHeaders {
    /// Construct an empty [`PsuHeaders`] for unattended background syncs
    /// ([`PsuMode::Background`]).
    #[must_use]
    pub fn background() -> Self {
        Self::default()
    }

    /// Alias for [`Self::background`] to start building online-mode headers fluently.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Return `true` when zero `Psu-*` headers are set (background mode).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.ip_address.is_none()
            && self.user_agent.is_none()
            && self.referer.is_none()
            && self.accept.is_none()
            && self.accept_charset.is_none()
            && self.accept_encoding.is_none()
            && self.accept_language.is_none()
            && self.geo_location.is_none()
    }

    /// Set `Psu-Ip-Address`.
    pub fn ip_address(mut self, value: impl AsRef<str>) -> Result<Self> {
        self.ip_address = Some(validate_header_value(PSU_IP_ADDRESS, value.as_ref())?);
        Ok(self)
    }

    /// Set `Psu-User-Agent`.
    pub fn user_agent(mut self, value: impl AsRef<str>) -> Result<Self> {
        self.user_agent = Some(validate_header_value(PSU_USER_AGENT, value.as_ref())?);
        Ok(self)
    }

    /// Set `Psu-Referer`.
    pub fn referer(mut self, value: impl AsRef<str>) -> Result<Self> {
        self.referer = Some(validate_header_value(PSU_REFERER, value.as_ref())?);
        Ok(self)
    }

    /// Set `Psu-Accept`.
    pub fn accept(mut self, value: impl AsRef<str>) -> Result<Self> {
        self.accept = Some(validate_header_value(PSU_ACCEPT, value.as_ref())?);
        Ok(self)
    }

    /// Set `Psu-Accept-Charset`.
    pub fn accept_charset(mut self, value: impl AsRef<str>) -> Result<Self> {
        self.accept_charset = Some(validate_header_value(PSU_ACCEPT_CHARSET, value.as_ref())?);
        Ok(self)
    }

    /// Set `Psu-Accept-Encoding`.
    pub fn accept_encoding(mut self, value: impl AsRef<str>) -> Result<Self> {
        self.accept_encoding = Some(validate_header_value(PSU_ACCEPT_ENCODING, value.as_ref())?);
        Ok(self)
    }

    /// Set `Psu-Accept-Language`.
    pub fn accept_language(mut self, value: impl AsRef<str>) -> Result<Self> {
        self.accept_language = Some(validate_header_value(PSU_ACCEPT_LANGUAGE, value.as_ref())?);
        Ok(self)
    }

    /// Set `Psu-Geo-Location` from numeric latitude (`[-90.0, 90.0]`) and longitude
    /// (`[-180.0, 180.0]`), formatted as `"{lat},{lon}"` with zero spaces.
    pub fn geo_location(mut self, lat: f64, lon: f64) -> Result<Self> {
        validate_lat_lon(lat, lon)?;
        let norm_lat = if lat == 0.0 { 0.0 } else { lat };
        let norm_lon = if lon == 0.0 { 0.0 } else { lon };
        self.geo_location = Some(format!("{norm_lat},{norm_lon}"));
        Ok(self)
    }

    /// Set `Psu-Geo-Location` from a raw `"<lat>,<lon>"` string containing no whitespace.
    pub fn geo_location_raw(mut self, raw: impl AsRef<str>) -> Result<Self> {
        let s = raw.as_ref();
        if s.is_empty()
            || s.bytes()
                .any(|b| b < 0x20 || b == 0x7F || b.is_ascii_whitespace())
        {
            return Err(Error::InvalidConfig(
                "Psu-Geo-Location must be '<lat>,<lon>' without whitespace or control characters"
                    .into(),
            ));
        }
        let mut parts = s.split(',');
        let (Some(lat_s), Some(lon_s), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(Error::InvalidConfig(
                "Psu-Geo-Location must have exact format '<lat>,<lon>'".into(),
            ));
        };
        let lat: f64 = lat_s
            .parse()
            .map_err(|_| Error::InvalidConfig("invalid Psu-Geo-Location latitude".into()))?;
        let lon: f64 = lon_s
            .parse()
            .map_err(|_| Error::InvalidConfig("invalid Psu-Geo-Location longitude".into()))?;
        validate_lat_lon(lat, lon)?;
        self.geo_location = Some(s.to_owned());
        Ok(self)
    }

    /// Render all configured `Psu-*` headers as `(name, value)` pairs.
    #[must_use]
    pub fn to_header_pairs(&self) -> Vec<(String, String)> {
        let entries: [(&str, &Option<String>); 8] = [
            (PSU_IP_ADDRESS, &self.ip_address),
            (PSU_USER_AGENT, &self.user_agent),
            (PSU_REFERER, &self.referer),
            (PSU_ACCEPT, &self.accept),
            (PSU_ACCEPT_CHARSET, &self.accept_charset),
            (PSU_ACCEPT_ENCODING, &self.accept_encoding),
            (PSU_ACCEPT_LANGUAGE, &self.accept_language),
            (PSU_GEO_LOCATION, &self.geo_location),
        ];

        entries
            .into_iter()
            .filter_map(|(name, value)| value.as_ref().map(|v| (name.to_owned(), v.clone())))
            .collect()
    }

    /// Validate this header set against an [`AspspData`]'s `required_psu_headers` using
    /// Enable Banking's all-or-nothing rule.
    ///
    /// # Errors
    /// Returns [`Error::MissingRequiredPsuHeaders`] when at least one `Psu-*` header is set
    /// (online mode) but one or more headers listed in `aspsp.required_psu_headers` are missing.
    pub fn validate_for_aspsp(&self, aspsp: &AspspData) -> Result<PsuMode> {
        self.validate_required_headers(&aspsp.required_psu_headers)
    }

    /// Validate this header set against an ASPSP's `required_psu_headers` list using
    /// Enable Banking's all-or-nothing rule.
    ///
    /// - If `self` is empty, returns `Ok(PsuMode::Background)`.
    /// - If `self` is non-empty, verifies every header name in `required` is present
    ///   (case-insensitively), returning [`Error::MissingRequiredPsuHeaders`] if any are
    ///   omitted.
    ///
    /// # Errors
    /// Returns [`Error::MissingRequiredPsuHeaders`] when `self` is non-empty and omits any
    /// header listed in `required`.
    ///
    /// # Examples
    /// ```
    /// use rs_enablebanking::{PsuHeaders, PsuMode};
    ///
    /// let required = vec!["Psu-Ip-Address".to_owned(), "Psu-User-Agent".to_owned()];
    /// assert_eq!(
    ///     PsuHeaders::background().validate_required_headers(&required)?,
    ///     PsuMode::Background
    /// );
    /// let online = PsuHeaders::new()
    ///     .ip_address("203.0.113.10")?
    ///     .user_agent("MyApp/1.0")?;
    /// assert_eq!(
    ///     online.validate_required_headers(&required)?,
    ///     PsuMode::Online
    /// );
    /// # Ok::<(), rs_enablebanking::Error>(())
    /// ```
    pub fn validate_required_headers(&self, required: &[String]) -> Result<PsuMode> {
        if self.is_empty() {
            return Ok(PsuMode::Background);
        }

        let present = self.present_header_names();
        let missing: Vec<String> = required
            .iter()
            .filter(|req| !present.iter().any(|p| p.eq_ignore_ascii_case(req)))
            .cloned()
            .collect();

        if !missing.is_empty() {
            return Err(Error::MissingRequiredPsuHeaders { missing });
        }

        Ok(PsuMode::Online)
    }

    fn present_header_names(&self) -> Vec<&'static str> {
        let entries: [(&'static str, bool); 8] = [
            (PSU_IP_ADDRESS, self.ip_address.is_some()),
            (PSU_USER_AGENT, self.user_agent.is_some()),
            (PSU_REFERER, self.referer.is_some()),
            (PSU_ACCEPT, self.accept.is_some()),
            (PSU_ACCEPT_CHARSET, self.accept_charset.is_some()),
            (PSU_ACCEPT_ENCODING, self.accept_encoding.is_some()),
            (PSU_ACCEPT_LANGUAGE, self.accept_language.is_some()),
            (PSU_GEO_LOCATION, self.geo_location.is_some()),
        ];

        entries
            .into_iter()
            .filter_map(|(name, set)| set.then_some(name))
            .collect()
    }
}

impl fmt::Debug for PsuHeaders {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PsuHeaders")
            .field("present", &self.present_header_names())
            .finish()
    }
}

fn validate_header_value(name: &str, raw: &str) -> Result<String> {
    if raw.trim().is_empty() {
        return Err(Error::InvalidConfig(format!(
            "PSU header '{name}' must not be empty"
        )));
    }
    if raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(Error::InvalidConfig(format!(
            "PSU header '{name}' must not contain ASCII control characters"
        )));
    }
    Ok(raw.to_owned())
}

fn validate_lat_lon(lat: f64, lon: f64) -> Result<()> {
    if !lat.is_finite() || !(-90.0..=90.0).contains(&lat) {
        return Err(Error::InvalidConfig(
            "Psu-Geo-Location latitude must be finite and within [-90.0, 90.0]".into(),
        ));
    }
    if !lon.is_finite() || !(-180.0..=180.0).contains(&lon) {
        return Err(Error::InvalidConfig(
            "Psu-Geo-Location longitude must be finite and within [-180.0, 180.0]".into(),
        ));
    }
    Ok(())
}
