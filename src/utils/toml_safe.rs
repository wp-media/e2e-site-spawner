//! Type-only TOML deserialization helpers for the setup config file.
//!
//! serde's default "invalid type" errors quote the offending value
//! (`invalid type: string "…"`, ``integer `…` as i128``), and the config may
//! hold a password typed under the wrong key. Every value the config reads
//! therefore goes through a visitor from this module, which keeps the
//! accepted scalars and reduces everything else to its TOML type name.
//!
//! Every `visit_*` the toml deserializer can call is implemented here (no
//! serde default is reachable): string, bool, i64, u64, i128, u128, f64,
//! array (`visit_seq`) and table/datetime (`visit_map`); `visit_bytes` and
//! `visit_unit` are covered too for completeness.

use std::fmt;

use serde::Deserializer;
use serde::de::{self, IgnoredAny, MapAccess, SeqAccess, Visitor};

/// Key under which toml presents a datetime as a one-entry map.
///
/// Mirrors the private `toml_datetime::datetime::FIELD` (toml_datetime
/// 1.1.x); pinned by a test. If toml ever renamed it, datetimes would be
/// reported as "table": a worse message, never a leak.
const TOML_DATETIME_KEY: &str = "$__toml_private_datetime";

/// Type name for an integer that does not fit in `i64`.
pub(crate) const OUT_OF_RANGE_INTEGER: &str = "integer (out of range)";

/// A TOML value as far as the config cares: an accepted scalar with its
/// value, or only the type name of anything else.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum TomlKind {
    /// A string.
    Str(String),
    /// An integer that fits in `i64`.
    Int(i64),
    /// A boolean.
    Bool(bool),
    /// Any other value, by type name only (`float`, `array`, `table`,
    /// `datetime`, [`OUT_OF_RANGE_INTEGER`]).
    Other(&'static str),
}

impl TomlKind {
    /// TOML type name of the value.
    pub(crate) fn type_name(&self) -> &'static str {
        match self {
            Self::Str(_) => "string",
            Self::Int(_) => "integer",
            Self::Bool(_) => "boolean",
            Self::Other(name) => name,
        }
    }
}

/// Reads any TOML value as a [`TomlKind`]; never fails on the value's type
/// and never puts a value into an error.
///
/// # Errors
/// Only the deserializer's own (syntax/structure) errors.
pub(crate) fn read_kind<'de, D: Deserializer<'de>>(deserializer: D) -> Result<TomlKind, D::Error> {
    deserializer.deserialize_any(KindVisitor)
}

impl<'de> serde::Deserialize<'de> for TomlKind {
    /// Same as [`read_kind`] (lets maps use `next_entry::<String, TomlKind>`).
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        read_kind(deserializer)
    }
}

/// `<expected>, got <type>` error for a wrong-typed value (no value).
pub(crate) fn type_error<E: de::Error>(expected: &str, got: &TomlKind) -> E {
    E::custom(format!("{expected}, got {}", got.type_name()))
}

/// `<what> must be a table, got <got>` error (no value).
pub(crate) fn not_a_table<E: de::Error>(what: &str, got: &str) -> E {
    E::custom(format!("{what} must be a table, got {got}"))
}

/// Visitor behind [`read_kind`].
struct KindVisitor;

impl<'de> Visitor<'de> for KindVisitor {
    type Value = TomlKind;

    /// Never shown: every input type is accepted.
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any TOML value")
    }

    /// A boolean.
    fn visit_bool<E: de::Error>(self, v: bool) -> Result<TomlKind, E> {
        Ok(TomlKind::Bool(v))
    }

    /// An `i64` integer.
    fn visit_i64<E: de::Error>(self, v: i64) -> Result<TomlKind, E> {
        Ok(TomlKind::Int(v))
    }

    /// A `u64` integer; above `i64::MAX` it is out of range.
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<TomlKind, E> {
        Ok(i64::try_from(v).map_or(TomlKind::Other(OUT_OF_RANGE_INTEGER), TomlKind::Int))
    }

    /// Always out of range (toml uses it only beyond 64 bits).
    fn visit_i128<E: de::Error>(self, _: i128) -> Result<TomlKind, E> {
        Ok(TomlKind::Other(OUT_OF_RANGE_INTEGER))
    }

    /// Always out of range (toml uses it only beyond 64 bits).
    fn visit_u128<E: de::Error>(self, _: u128) -> Result<TomlKind, E> {
        Ok(TomlKind::Other(OUT_OF_RANGE_INTEGER))
    }

    /// A float.
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<TomlKind, E> {
        Ok(TomlKind::Other("float"))
    }

    /// A string.
    fn visit_str<E: de::Error>(self, v: &str) -> Result<TomlKind, E> {
        Ok(TomlKind::Str(v.to_string()))
    }

    /// An owned string.
    fn visit_string<E: de::Error>(self, v: String) -> Result<TomlKind, E> {
        Ok(TomlKind::Str(v))
    }

    /// Not produced by TOML; reported by type.
    fn visit_bytes<E: de::Error>(self, _: &[u8]) -> Result<TomlKind, E> {
        Ok(TomlKind::Other("bytes"))
    }

    /// Not produced by TOML; reported by type.
    fn visit_unit<E: de::Error>(self) -> Result<TomlKind, E> {
        Ok(TomlKind::Other("empty value"))
    }

    /// An array: drained without inspecting the elements.
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<TomlKind, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(TomlKind::Other("array"))
    }

    /// A table, or a datetime (toml's one-entry map under
    /// [`TOML_DATETIME_KEY`]); drained without inspecting the values.
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<TomlKind, A::Error> {
        let first = map.next_key::<String>()?;
        if first.is_some() {
            map.next_value::<IgnoredAny>()?;
        }
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        match first.as_deref() {
            Some(TOML_DATETIME_KEY) => Ok(TomlKind::Other("datetime")),
            _ => Ok(TomlKind::Other("table")),
        }
    }
}

/// Implements, inside an `impl Visitor` that only accepts tables
/// (`visit_map`), every other `visit_*` the toml deserializer can call as a
/// [`not_a_table`] error naming the type only. serde's defaults would quote
/// the value. `$what` is the error's subject.
macro_rules! refuse_non_tables {
    ($what:literal) => {
        fn visit_bool<E: serde::de::Error>(self, _: bool) -> Result<Self::Value, E> {
            Err($crate::utils::toml_safe::not_a_table($what, "boolean"))
        }
        fn visit_i64<E: serde::de::Error>(self, _: i64) -> Result<Self::Value, E> {
            Err($crate::utils::toml_safe::not_a_table($what, "integer"))
        }
        fn visit_u64<E: serde::de::Error>(self, _: u64) -> Result<Self::Value, E> {
            Err($crate::utils::toml_safe::not_a_table($what, "integer"))
        }
        fn visit_i128<E: serde::de::Error>(self, _: i128) -> Result<Self::Value, E> {
            Err($crate::utils::toml_safe::not_a_table($what, "integer"))
        }
        fn visit_u128<E: serde::de::Error>(self, _: u128) -> Result<Self::Value, E> {
            Err($crate::utils::toml_safe::not_a_table($what, "integer"))
        }
        fn visit_f64<E: serde::de::Error>(self, _: f64) -> Result<Self::Value, E> {
            Err($crate::utils::toml_safe::not_a_table($what, "float"))
        }
        fn visit_str<E: serde::de::Error>(self, _: &str) -> Result<Self::Value, E> {
            Err($crate::utils::toml_safe::not_a_table($what, "string"))
        }
        fn visit_bytes<E: serde::de::Error>(self, _: &[u8]) -> Result<Self::Value, E> {
            Err($crate::utils::toml_safe::not_a_table($what, "bytes"))
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, _: A) -> Result<Self::Value, A::Error> {
            Err($crate::utils::toml_safe::not_a_table($what, "array"))
        }
    };
}
pub(crate) use refuse_non_tables;

#[cfg(test)]
mod tests {
    use super::*;

    /// Reads `value` (a TOML value expression) through [`read_kind`].
    fn kind(value: &str) -> TomlKind {
        let mut table: std::collections::BTreeMap<String, TomlKind> =
            toml::from_str(&format!("v = {value}")).expect(value);
        table.remove("v").expect("v")
    }

    #[test]
    fn accepted_scalars_keep_their_value() {
        assert_eq!(kind("\"a\""), TomlKind::Str("a".into()));
        assert_eq!(kind("'lit'"), TomlKind::Str("lit".into()));
        assert_eq!(kind("-9223372036854775808"), TomlKind::Int(i64::MIN));
        assert_eq!(kind("9223372036854775807"), TomlKind::Int(i64::MAX));
        assert_eq!(kind("0x10"), TomlKind::Int(16));
        assert_eq!(kind("true"), TomlKind::Bool(true));
    }

    #[test]
    fn everything_else_is_only_a_type_name() {
        for (value, name) in [
            ("9223372036854775808", OUT_OF_RANGE_INTEGER),
            ("18446744073709551615", OUT_OF_RANGE_INTEGER),
            ("4111111111111111111111", OUT_OF_RANGE_INTEGER),
            ("-4111111111111111111111", OUT_OF_RANGE_INTEGER),
            ("0xFFFFFFFFFFFFFFFFFF", OUT_OF_RANGE_INTEGER),
            ("4_111_111_111_111_111_111_111", OUT_OF_RANGE_INTEGER),
            ("1.5", "float"),
            ("inf", "float"),
            ("[4111111111111111111111, \"x\"]", "array"),
            ("{ a = 4111111111111111111111 }", "table"),
            ("{}", "table"),
            ("1979-05-27T07:32:00Z", "datetime"),
            ("1979-05-27", "datetime"),
            ("07:32:00", "datetime"),
        ] {
            assert_eq!(kind(value), TomlKind::Other(name), "{value}");
        }
    }

    #[test]
    fn type_names_and_errors_carry_no_value() {
        assert_eq!(TomlKind::Str("secret".into()).type_name(), "string");
        assert_eq!(TomlKind::Int(5).type_name(), "integer");
        assert_eq!(TomlKind::Bool(true).type_name(), "boolean");
        let e: toml::de::Error = type_error("expected a boolean", &TomlKind::Str("secret".into()));
        assert_eq!(e.message(), "expected a boolean, got string");
        let e: toml::de::Error = not_a_table("profiles", "array");
        assert_eq!(e.message(), "profiles must be a table, got array");
    }
}
