use std::collections::HashMap;

use anyhow::{Context, Result};
use zbus::{DynamicType, OwnedVariant, Variant};

pub(crate) type ConnectionSettings = HashMap<String, HashMap<String, OwnedVariant>>;

pub(crate) fn owned_value<'a, T>(value: T) -> Result<OwnedVariant>
where
    T: Into<Variant<'a>> + DynamicType,
{
    OwnedVariant::try_from(Variant::new(value)).context("create D-Bus variant value")
}

/// Encode a heterogeneous D-Bus dictionary without cloning its input values.
pub(crate) fn value_map<const N: usize>(
    values: [(&str, Variant<'_>); N],
) -> Result<HashMap<String, OwnedVariant>> {
    values
        .into_iter()
        .map(|(key, value)| Ok((key.to_string(), OwnedVariant::try_from(value)?)))
        .collect::<Result<_>>()
        .context("create D-Bus variant dictionary")
}

/// Read a typed property by reference; a missing or differently typed value
/// remains absent rather than being coerced or cloned.
pub(crate) fn setting<'a, T>(section: &'a HashMap<String, OwnedVariant>, key: &str) -> Option<T>
where
    T: TryFrom<&'a OwnedVariant>,
{
    section.get(key)?.try_into().ok()
}

/// Read strict D-Bus text; unlike `setting_text`, byte arrays are not accepted.
pub(crate) fn setting_string(section: &HashMap<String, OwnedVariant>, key: &str) -> Option<String> {
    setting::<&str>(section, key).map(str::to_string)
}

/// Decode a whole string array, including variant-wrapped elements, without
/// cloning the D-Bus container. A malformed element invalidates the whole list.
pub(crate) fn setting_strings(section: &HashMap<String, OwnedVariant>, key: &str) -> Vec<String> {
    section
        .get(key)
        .and_then(|value| value_list(value))
        .unwrap_or_default()
}

/// Decode elements by reference, allocating only the output list, not a copy
/// of the D-Bus container. As with zvariant's owned conversion, one invalid
/// element rejects the entire list (including variant-wrapped elements).
pub(crate) fn value_list<'a, T>(value: &'a Variant<'a>) -> Option<Vec<T>>
where
    T: TryFrom<&'a Variant<'a>>,
    T::Error: Into<zbus::Error>,
{
    <&zbus::Array<'_>>::try_from(value)
        .ok()?
        .inner()
        .iter()
        .map(Variant::downcast_ref)
        .collect::<Result<_, _>>()
        .ok()
}

/// Borrow string-keyed dictionaries without cloning their keys or values.
/// Reject the whole container on an invalid entry/key, just like owned decoding.
pub(crate) fn value_dicts<'a>(value: &'a Variant<'a>) -> Option<Vec<&'a zbus::Dict<'a, 'a>>> {
    let dictionaries = value_list::<&zbus::Dict<'_, '_>>(value)?;
    dictionaries
        .iter()
        .all(|dict| dict.iter().all(|(key, _)| <&str>::try_from(key).is_ok()))
        .then_some(dictionaries)
}

/// Borrow string dictionary entries, rejecting the entire map on a bad key or
/// value, just like the owned conversion. In particular, never copy VPN secrets.
pub(crate) fn value_string_map(value: &OwnedVariant) -> Option<HashMap<&str, &str>> {
    <&zbus::Dict<'_, '_>>::try_from(value)
        .ok()?
        .iter()
        .map(|(key, value)| Some((key.downcast_ref().ok()?, value.downcast_ref().ok()?)))
        .collect()
}

/// NetworkManager's legacy settings also encode text as UTF-8 byte arrays.
/// Keep this distinct from strict string inspection (`value_string`).
pub(crate) fn setting_text(section: &HashMap<String, OwnedVariant>, key: &str) -> Option<String> {
    section.get(key).and_then(|value| value_text(value))
}

pub(crate) fn value_text(value: &Variant<'_>) -> Option<String> {
    value_string(value).or_else(|| String::from_utf8(value_list(value)?).ok())
}

/// NM uses signed 32-bit values here; tolerate the older wider/unsigned forms
/// only when they fit, without truncating, parsing strings, or coercing booleans.
pub(crate) fn setting_i32(section: &HashMap<String, OwnedVariant>, key: &str) -> Option<i32> {
    setting(section, key).or_else(|| {
        let wide =
            setting::<i64>(section, key).or_else(|| setting::<u32>(section, key).map(i64::from))?;
        wide.try_into().ok()
    })
}

pub(crate) fn value_string(value: &Variant<'_>) -> Option<String> {
    <&str>::try_from(value).ok().map(str::to_string)
}

pub(crate) fn insert_string(
    section: &mut HashMap<String, OwnedVariant>,
    key: &str,
    value: &str,
) -> Result<()> {
    section.insert(key.to_string(), owned_value(value)?);
    Ok(())
}

pub(crate) fn insert_optional_string(
    section: &mut HashMap<String, OwnedVariant>,
    key: &str,
    value: Option<&str>,
) -> Result<()> {
    insert_optional_value(section, key, value.filter(|value| !value.is_empty()))
}

pub(crate) fn insert_optional_strings(
    section: &mut HashMap<String, OwnedVariant>,
    values: &[(&str, Option<&str>)],
) -> Result<()> {
    values
        .iter()
        .try_for_each(|(key, value)| insert_optional_string(section, key, *value))
}

pub(crate) fn insert_optional_value<'a, T>(
    section: &mut HashMap<String, OwnedVariant>,
    key: &str,
    value: Option<T>,
) -> Result<()>
where
    T: Into<Variant<'a>> + DynamicType,
{
    if let Some(value) = value {
        section.insert(key.to_string(), owned_value(value)?);
    }
    Ok(())
}

pub(crate) fn insert_optional_values<'a, T>(
    section: &mut HashMap<String, OwnedVariant>,
    values: impl IntoIterator<Item = (&'a str, Option<T>)>,
) -> Result<()>
where
    T: Into<Variant<'static>> + DynamicType,
{
    values
        .into_iter()
        .try_for_each(|(key, value)| insert_optional_value(section, key, value))
}
