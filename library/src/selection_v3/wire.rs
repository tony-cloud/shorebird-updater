use super::{ensure, Error, Result};
use base64::{engine::general_purpose as b64, Engine};
use regex::Regex;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::LazyLock;

pub(super) const CONTROL: usize = 256 * 1024;
pub(super) const DEVICE: usize = 8 * 1024;
const MAX_DEPTH: u8 = 16;

#[derive(Clone, Copy)]
struct Node(u8);

impl<'de> DeserializeSeed<'de> for Node {
    type Value = Value;
    fn deserialize<D: Deserializer<'de>>(
        self,
        deserializer: D,
    ) -> std::result::Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

fn valid_text(s: &str) -> bool {
    !s.chars().any(|c| c <= '\u{1f}' || c == '\u{7f}')
}

impl<'de> Visitor<'de> for Node {
    type Value = Value;
    fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt.write_str("bounded protocol JSON")
    }
    fn visit_unit<E: de::Error>(self) -> std::result::Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E: de::Error>(self, v: bool) -> std::result::Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Value, E> {
        if v > i64::MAX as u64 {
            return Err(E::custom("integer range"));
        }
        Ok(Value::Number(Number::from(v)))
    }
    fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Value, E> {
        Ok(Value::Number(Number::from(v)))
    }
    fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Value, E> {
        if !valid_text(v) {
            return Err(E::custom("control character"));
        }
        Ok(Value::String(v.to_owned()))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut input: A) -> std::result::Result<Value, A::Error> {
        if self.0 >= MAX_DEPTH {
            return Err(de::Error::custom("depth"));
        }
        let mut map = Map::new();
        while let Some(key) = input.next_key::<String>()? {
            if !valid_text(&key) || map.contains_key(&key) {
                return Err(de::Error::custom("member"));
            }
            map.insert(key, input.next_value_seed(Node(self.0 + 1))?);
        }
        Ok(Value::Object(map))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut input: A) -> std::result::Result<Value, A::Error> {
        if self.0 >= MAX_DEPTH {
            return Err(de::Error::custom("depth"));
        }
        let mut values = Vec::new();
        while let Some(value) = input.next_element_seed(Node(self.0 + 1))? {
            values.push(value);
        }
        Ok(Value::Array(values))
    }
}

pub(crate) fn parse(bytes: &[u8], cap: usize, canonical: bool) -> Result<Value> {
    let value = parse_at_depth(bytes, cap, 0)?;
    if canonical {
        ensure(encode(&value)? == bytes, Error::Malformed)?;
    }
    Ok(value)
}

fn parse_at_depth(bytes: &[u8], cap: usize, depth: u8) -> Result<Value> {
    ensure(bytes.len() <= cap, Error::Malformed)?;
    let mut reader = serde_json::Deserializer::from_slice(bytes);
    let mut value = Node(depth)
        .deserialize(&mut reader)
        .map_err(|_| Error::Malformed)?;
    reader.end().map_err(|_| Error::Malformed)?;
    value.sort_all_objects();
    Ok(value)
}

/// Parse bounded outer syntax first. Content members are kept as raw spans so
/// their semantic errors cannot suppress an independently valid authority.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CheckResponse<'a> {
    version: u8,
    #[serde(borrow)]
    trust: &'a serde_json::value::RawValue,
    #[serde(borrow)]
    delegation: &'a serde_json::value::RawValue,
    #[serde(borrow, default, deserialize_with = "present_raw")]
    statement: Option<&'a serde_json::value::RawValue>,
    #[serde(borrow, default, deserialize_with = "present_raw")]
    selection: Option<&'a serde_json::value::RawValue>,
}

fn present_raw<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<&'de serde_json::value::RawValue>, D::Error> {
    // An explicit JSON null is a span. Omission has no span.
    serde::Deserialize::deserialize(deserializer).map(Some)
}

impl CheckResponse<'_> {
    pub fn parse(bytes: &[u8]) -> Result<CheckResponse<'_>> {
        ensure(bytes.len() <= CONTROL, Error::Malformed)?;
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Malformed)?;
        let wrapper: CheckResponse<'_> =
            serde_json::from_str(text).map_err(|_| Error::Malformed)?;
        ensure(wrapper.version == 3, Error::Malformed)?;
        Ok(wrapper)
    }

    pub fn authority(&self) -> Result<(Value, Value)> {
        let trust = parse_at_depth(self.trust.get().as_bytes(), CONTROL, 1)?;
        let delegation = parse_at_depth(self.delegation.get().as_bytes(), CONTROL, 1)?;
        shape(
            "authority-response",
            &serde_json::json!({"trust": &trust, "delegation": &delegation}),
        )?;
        Ok((trust, delegation))
    }

    pub fn content(&self) -> Result<(Value, Value)> {
        let member = |raw: Option<&serde_json::value::RawValue>| {
            parse_at_depth(raw.ok_or(Error::Malformed)?.get().as_bytes(), CONTROL, 1)
        };
        Ok((member(self.statement)?, member(self.selection)?))
    }
}

pub(super) fn encode(v: &Value) -> Result<Vec<u8>> {
    let mut sorted = v.clone();
    sorted.sort_all_objects();
    serde_json::to_vec(&sorted).map_err(|_| Error::Malformed)
}

static SCHEMA: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("wire.schema.json")).expect("frozen selection schema")
});
static PATTERNS: LazyLock<BTreeMap<&'static str, Regex>> = LazyLock::new(|| {
    fn collect(node: &'static Value, out: &mut BTreeMap<&'static str, Regex>) {
        if let Some(pattern) = node.get("pattern").and_then(Value::as_str) {
            out.entry(pattern)
                .or_insert_with(|| Regex::new(pattern).expect("frozen field pattern"));
        }
        match node {
            Value::Object(map) => map.values().for_each(|item| collect(item, out)),
            Value::Array(items) => items.iter().for_each(|item| collect(item, out)),
            _ => (),
        }
    }
    let mut patterns = BTreeMap::new();
    collect(&SCHEMA, &mut patterns);
    patterns
});

pub(super) fn shape(kind: &str, v: &Value) -> Result<()> {
    let spec = SCHEMA["$defs"].get(kind).ok_or(Error::Malformed)?;
    validate(spec, v)
}

fn validate(spec: &Value, v: &Value) -> Result<()> {
    if let Some(name) = spec["$ref"].as_str() {
        return shape(name.strip_prefix("#/$defs/").ok_or(Error::Malformed)?, v);
    }
    if let Some(choices) = spec["anyOf"].as_array() {
        return ensure(
            choices.iter().any(|choice| validate(choice, v).is_ok()),
            Error::Malformed,
        );
    }
    if let Some(literal) = spec.get("const") {
        return ensure(literal == v, Error::Malformed);
    }
    if let Some(values) = spec["enum"].as_array() {
        return ensure(values.contains(v), Error::Malformed);
    }
    match spec["type"].as_str() {
        Some("null") => ensure(v.is_null(), Error::Malformed),
        Some("object") => {
            let fields = v.as_object().ok_or(Error::Malformed)?;
            let properties = spec["properties"].as_object().ok_or(Error::Malformed)?;
            let required = spec["required"].as_array().ok_or(Error::Malformed)?;
            for key in required {
                let name = key.as_str().ok_or(Error::Malformed)?;
                ensure(fields.contains_key(name), Error::Malformed)?;
            }
            for (key, value) in fields {
                validate(properties.get(key).ok_or(Error::Malformed)?, value)?;
            }
            Ok(())
        }
        Some("array") => {
            let values = v.as_array().ok_or(Error::Malformed)?;
            let len = values.len() as u64;
            ensure(
                len >= spec["minItems"].as_u64().unwrap_or(0)
                    && len <= spec["maxItems"].as_u64().ok_or(Error::Malformed)?,
                Error::Malformed,
            )?;
            values
                .iter()
                .try_for_each(|element| validate(&spec["items"], element))
        }
        Some("string") => {
            let s = v.as_str().ok_or(Error::Malformed)?;
            let len = s.len() as u64;
            ensure(
                valid_text(s)
                    && len >= spec["minLength"].as_u64().unwrap_or(0)
                    && len <= spec["maxLength"].as_u64().unwrap_or(CONTROL as u64),
                Error::Malformed,
            )?;
            let pattern = spec["pattern"].as_str().ok_or(Error::Malformed)?;
            ensure(PATTERNS[pattern].is_match(s), Error::Malformed)
        }
        _ => Err(Error::Malformed),
    }
}

pub(super) fn unb64(v: &Value, cap: usize, url: bool) -> Result<Vec<u8>> {
    let text = v.as_str().ok_or(Error::Malformed)?;
    ensure(text.len() <= cap.div_ceil(3) * 4, Error::Malformed)?;
    let codec = if url {
        b64::URL_SAFE_NO_PAD
    } else {
        b64::STANDARD
    };
    let raw = codec.decode(text).map_err(|_| Error::Malformed)?;
    ensure(
        raw.len() <= cap && codec.encode(&raw) == text,
        Error::Malformed,
    )?;
    Ok(raw)
}

pub(super) fn number(v: &Value) -> Result<u64> {
    v.as_str()
        .ok_or(Error::Malformed)?
        .parse()
        .map_err(|_| Error::Malformed)
}
