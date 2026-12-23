use saphyr_parser::{Event, Parser, ScalarStyle};
use serde_json::{Map, Value};

const MAX_DEPTH: usize = 64;

enum Frame {
    Map(Map<String, Value>, Option<String>),
    Seq(Vec<Value>),
}

/// Reads every document of a YAML lockfile, keeping every plain value except null as text. Returns
/// `None` for malformed YAML and for forms no package manager writes but that loaders resolve in
/// their own ways: anchors, aliases, tags, merge and `__proto__` keys, duplicate keys, and
/// collections as keys.
pub(super) fn parse_yaml_documents(content: &str) -> Option<Vec<Value>> {
    let mut docs = Vec::new();
    let mut stack: Vec<Frame> = Vec::new();
    for event in Parser::new_from_str(content) {
        let value = match event.ok()?.0 {
            Event::MappingStart(0, None) if stack.len() < MAX_DEPTH => {
                stack.push(Frame::Map(Map::new(), None));
                continue;
            }
            Event::SequenceStart(0, None) if stack.len() < MAX_DEPTH => {
                stack.push(Frame::Seq(Vec::new()));
                continue;
            }
            Event::MappingEnd | Event::SequenceEnd => match stack.pop()? {
                Frame::Map(map, _) => Value::Object(map),
                Frame::Seq(items) => Value::Array(items),
            },
            Event::Scalar(text, style, 0, None) => {
                if let Some(Frame::Map(_, key @ None)) = stack.last_mut() {
                    *key = Some(text.into_owned());
                    continue;
                }
                match (style, text.as_ref()) {
                    (ScalarStyle::Plain, "" | "~" | "null") => Value::Null,
                    _ => Value::String(text.into_owned()),
                }
            }
            Event::Alias(_)
            | Event::MappingStart(..)
            | Event::SequenceStart(..)
            | Event::Scalar(..) => return None,
            _ => continue,
        };
        match stack.last_mut() {
            None => docs.push(value),
            Some(Frame::Seq(items)) => items.push(value),
            Some(Frame::Map(map, key)) => {
                let key = key.take().filter(|k| k != "<<" && k != "__proto__")?;
                if map.insert(key, value).is_some() {
                    return None;
                }
            }
        }
    }
    Some(docs)
}
