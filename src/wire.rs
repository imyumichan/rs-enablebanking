//! Resilient wire-format serde helpers, forward-compatible enum macro, and zero-PII
//! structural JSON shape renderer.
//!
//! Real-world Enable Banking ASPSP payloads contain several documented discrepancies
//! relative to strict OpenAPI schemas: explicit `null` for optional lists/booleans,
//! empty `""` identifiers, datetime prefixes in civil date fields, integer `member_id`
//! values, and single-object wrappers where arrays are documented. Every helper here
//! handles those quirks without losing fidelity or panicking.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::marker::PhantomData;

use jiff::Timestamp;
use jiff::civil::{Date, DateTime};
use rust_decimal::Decimal;
use serde::Deserialize;
use serde::de::{self, Deserializer, IntoDeserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

/// Maximum recursion depth rendered by [`describe_payload_shape`].
const MAX_SHAPE_DEPTH: usize = 16;

/// Maximum number of object keys expanded per object in [`describe_payload_shape`].
const MAX_SHAPE_OBJECT_KEYS: usize = 64;

/// Deserialize JSON `null` (or missing field when paired with `#[serde(default)]`) as
/// `T::default()`.
pub fn null_as_default<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
}

/// Deserialize JSON `null`, `""`, or whitespace-only strings as `None`; otherwise convert
/// the trimmed non-empty string into `T` via [`TryFrom<String>`].
pub fn opt_empty_str_as_none<'de, D, T>(deserializer: D) -> std::result::Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: TryFrom<String>,
    T::Error: fmt::Display,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    match opt {
        None => Ok(None),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                let candidate = if trimmed.len() == raw.len() {
                    raw
                } else {
                    trimmed.to_owned()
                };
                T::try_from(candidate).map(Some).map_err(de::Error::custom)
            }
        }
    }
}

/// Deserialize an optional civil [`Date`] accepting `null`, `""`, `"YYYY-MM-DD"`, or a
/// validated ISO 8601 / RFC 3339 datetime string (extracting the leading civil date).
pub fn opt_flexible_date<'de, D>(deserializer: D) -> std::result::Result<Option<Date>, D::Error>
where
    D: Deserializer<'de>,
{
    let opt = Option::<String>::deserialize(deserializer)?;
    let Some(raw) = opt else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    if let Ok(date) = trimmed.parse::<Date>() {
        return Ok(Some(date));
    }

    if trimmed.len() > 10 && matches!(trimmed.as_bytes().get(10), Some(b'T' | b't' | b' ')) {
        let valid_datetime =
            trimmed.parse::<Timestamp>().is_ok() || trimmed.parse::<DateTime>().is_ok();
        if valid_datetime && let Some(date_prefix) = trimmed.get(..10) {
            return date_prefix
                .parse::<Date>()
                .map(Some)
                .map_err(de::Error::custom);
        }
    }

    Err(de::Error::custom(
        "expected YYYY-MM-DD date or ISO datetime",
    ))
}

/// Deserialize an optional string that may arrive on the wire as a JSON string, signed or
/// unsigned integer (e.g., `member_id: 20368`), or `null`.
pub fn opt_string_or_int<'de, D>(deserializer: D) -> std::result::Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct StringOrIntVisitor;

    impl<'de> Visitor<'de> for StringOrIntVisitor {
        type Value = Option<String>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a string, integer, or null")
        }

        fn visit_none<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> std::result::Result<Self::Value, D::Error> {
            deserializer.deserialize_any(self)
        }

        fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
            if v.trim().is_empty() {
                Ok(None)
            } else {
                Ok(Some(v.to_owned()))
            }
        }

        fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Self::Value, E> {
            if v.trim().is_empty() {
                Ok(None)
            } else {
                Ok(Some(v))
            }
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }
    }

    deserializer.deserialize_any(StringOrIntVisitor)
}

/// Deserialize a JSON array `[T]`, a single JSON value `T` (wrapped into `vec![v]`), or
/// `null` (as `Vec::new()`).
pub fn one_or_many<'de, D, T>(deserializer: D) -> std::result::Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    struct OneOrManyVisitor<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for OneOrManyVisitor<T> {
        type Value = Vec<T>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a sequence, a single value, or null")
        }

        fn visit_none<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_seq<A: SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0));
            while let Some(item) = seq.next_element()? {
                items.push(item);
            }
            Ok(items)
        }

        fn visit_map<A: MapAccess<'de>>(
            self,
            map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(map)).map(|item| vec![item])
        }

        fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
            T::deserialize(v.into_deserializer()).map(|item| vec![item])
        }

        fn visit_string<E: de::Error>(self, v: String) -> std::result::Result<Self::Value, E> {
            T::deserialize(v.into_deserializer()).map(|item| vec![item])
        }

        fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Self::Value, E> {
            T::deserialize(v.into_deserializer()).map(|item| vec![item])
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
            T::deserialize(v.into_deserializer()).map(|item| vec![item])
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
            T::deserialize(v.into_deserializer()).map(|item| vec![item])
        }
    }

    deserializer.deserialize_any(OneOrManyVisitor(PhantomData))
}

/// Generate a forward-compatible, `#[non_exhaustive]` wire enum with lossless
/// `Unknown(String)` round-tripping and optional wire aliases.
macro_rules! define_wire_enum {
    (
        $(#[$enum_meta:meta])*
        $vis:vis enum $name:ident {
            $(
                $(#[$var_meta:meta])*
                $variant:ident => $primary:literal $(| $alias:literal)*
            ),+ $(,)?
        }
    ) => {
        $(#[$enum_meta])*
        #[derive(Debug, Clone, PartialEq, Eq, Hash)]
        #[non_exhaustive]
        $vis enum $name {
            $(
                $(#[$var_meta])*
                $variant,
            )+
            /// Unrecognized wire value preserved losslessly for forward compatibility.
            Unknown(String),
        }

        impl $name {
            /// All documented canonical wire values for this enum (excluding [`Self::Unknown`]).
            pub const ALL_KNOWN_WIRE_VALUES: &'static [&'static str] = &[$($primary,)+];

            /// Return the canonical Enable Banking wire string for this value.
            #[must_use]
            pub fn as_str(&self) -> &str {
                match self {
                    $(Self::$variant => $primary,)+
                    Self::Unknown(raw) => raw.as_str(),
                }
            }
        }

        impl ::std::fmt::Display for $name {
            fn fmt(&self, f: &mut ::std::fmt::Formatter<'_>) -> ::std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl ::std::str::FromStr for $name {
            type Err = ::std::convert::Infallible;

            fn from_str(s: &str) -> ::std::result::Result<Self, Self::Err> {
                Ok(match s {
                    $($primary $(| $alias)* => Self::$variant,)+
                    other => Self::Unknown(other.to_owned()),
                })
            }
        }

        impl ::std::convert::From<String> for $name {
            fn from(raw: String) -> Self {
                match raw.as_str() {
                    $($primary $(| $alias)* => Self::$variant,)+
                    _ => Self::Unknown(raw),
                }
            }
        }

        impl ::serde::Serialize for $name {
            fn serialize<S: ::serde::Serializer>(
                &self,
                serializer: S,
            ) -> ::std::result::Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> ::serde::Deserialize<'de> for $name {
            fn deserialize<D: ::serde::Deserializer<'de>>(
                deserializer: D,
            ) -> ::std::result::Result<Self, D::Error> {
                let raw = String::deserialize(deserializer)?;
                Ok(match raw.as_str() {
                    $($primary $(| $alias)* => Self::$variant,)+
                    _ => Self::Unknown(raw),
                })
            }
        }
    };
}

pub(crate) use define_wire_enum;

/// Render a zero-PII structural shape description of an arbitrary JSON [`Value`].
///
/// Emits **only** JSON object keys, array lengths, and primitive type labels (`str`, `num`,
/// `bool`, `null`). Scalar values (IBANs, names, amounts, tokens, remittance strings) are
/// never included in the output. Recursion is bounded at 16 levels so maliciously nested
/// payloads cannot overflow the stack.
///
/// Example output:
/// `{accounts: [{account_id: {iban: str}, currency: str, uid: null} x 2], session_id: str}`
#[must_use]
pub fn describe_payload_shape(value: &Value) -> String {
    render_shape(value, 0)
}

fn render_shape(value: &Value, depth: usize) -> String {
    if depth >= MAX_SHAPE_DEPTH {
        return "...".to_owned();
    }
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(_) => "bool".to_owned(),
        Value::Number(_) => "num".to_owned(),
        Value::String(_) => "str".to_owned(),
        Value::Array(items) => render_array_shape(items, depth + 1),
        Value::Object(map) => render_object_shape(map, depth + 1),
    }
}

fn render_object_shape(map: &serde_json::Map<String, Value>, depth: usize) -> String {
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort();

    let total = keys.len();
    let shown = total.min(MAX_SHAPE_OBJECT_KEYS);
    let mut parts = Vec::with_capacity(shown + usize::from(total > shown));
    for key in keys.into_iter().take(shown) {
        if let Some(val) = map.get(key) {
            parts.push(format!("{key}: {}", render_shape(val, depth)));
        }
    }
    if total > shown {
        parts.push(format!("+{} more", total - shown));
    }
    format!("{{{}}}", parts.join(", "))
}

fn render_array_shape(items: &[Value], depth: usize) -> String {
    if items.is_empty() {
        return "[]".to_owned();
    }

    let len = items.len();
    if items.iter().all(Value::is_object) {
        let merged = render_merged_objects_shape(items, depth);
        return format_counted_array(&merged, len);
    }

    let mut distinct = BTreeSet::new();
    for item in items {
        distinct.insert(render_shape(item, depth));
    }
    let union = distinct.into_iter().collect::<Vec<_>>().join("|");
    format_counted_array(&union, len)
}

fn render_merged_objects_shape(items: &[Value], depth: usize) -> String {
    if depth >= MAX_SHAPE_DEPTH {
        return "{...}".to_owned();
    }

    let mut key_shapes: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for item in items {
        if let Value::Object(map) = item {
            for (k, v) in map {
                key_shapes
                    .entry(k.as_str())
                    .or_default()
                    .insert(render_shape(v, depth + 1));
            }
        }
    }

    let total = key_shapes.len();
    let shown = total.min(MAX_SHAPE_OBJECT_KEYS);
    let mut parts = Vec::with_capacity(shown + usize::from(total > shown));
    for (key, shapes) in key_shapes.into_iter().take(shown) {
        let union = shapes.into_iter().collect::<Vec<_>>().join("|");
        parts.push(format!("{key}: {union}"));
    }
    if total > shown {
        parts.push(format!("+{} more", total - shown));
    }
    format!("{{{}}}", parts.join(", "))
}

fn format_counted_array(element_shape: &str, len: usize) -> String {
    if len == 1 {
        format!("[{element_shape}]")
    } else {
        format!("[{element_shape} x {len}]")
    }
}

/// Deserialize an optional exact [`Decimal`] that may arrive on the wire as a JSON string,
/// integer, floating-point number, empty string, or `null`.
pub fn opt_decimal_str_or_num<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<Decimal>, D::Error>
where
    D: Deserializer<'de>,
{
    struct DecimalOrStrVisitor;

    impl<'de> Visitor<'de> for DecimalOrStrVisitor {
        type Value = Option<Decimal>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a decimal string, number, or null")
        }

        fn visit_none<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> std::result::Result<Self::Value, D::Error> {
            deserializer.deserialize_any(self)
        }

        fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
            let trimmed = v.trim();
            if trimmed.is_empty() {
                return Ok(None);
            }
            trimmed
                .parse::<Decimal>()
                .map(Some)
                .map_err(de::Error::custom)
        }

        fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
            Ok(Some(Decimal::from(v)))
        }

        fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
            Ok(Some(Decimal::from(v)))
        }

        fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
            Decimal::try_from(v).map(Some).map_err(de::Error::custom)
        }
    }

    deserializer.deserialize_any(DecimalOrStrVisitor)
}
