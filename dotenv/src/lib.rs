#![forbid(unsafe_code)]

use pest::iterators::Pair;
use pest::Parser;
use pest_derive::Parser;
use std::collections::HashMap;
pub mod schema;
pub mod types;
#[derive(Parser)]
#[grammar = "dotenv.pest"]
struct DotenvLineParser;
pub use types::{
    validate_value_against_constraints, DiffItem, DirectiveSource, Entry, FileConfig, FormatType,
    Line, PushTarget, QuoteType, Schema, SchemaEntry, SecretsManagerOptions, Severity, SsmOptions,
    ValidationError, VarType, ENV_DIRECTIVES, SCHEMA_DIRECTIVES, SCHEMA_FILE_LEVEL_DIRECTIVES,
};

/// Directives whose values need quoting in output: @pattern="...", @deprecated="..."
const QUOTED_VALUE_DIRECTIVES: &[&str] = &["pattern", "deprecated"];

pub fn lines_to_string(lines: &[Line]) -> String {
    let mut output = String::new();
    let mut in_directive = false;

    for x in lines {
        match x {
            Line::Directive { name, value } => {
                if in_directive {
                    // Continue on same line
                    output.push(' ');
                } else {
                    output.push_str("# ");
                    in_directive = true;
                }
                match value {
                    Some(v) if name == "dotsec" => {
                        // @dotsec(params) — paren-grouped, not = separated.
                        // Value carries the raw "name=value, name=value" body.
                        output.push_str(&format!("@dotsec({})", v));
                    }
                    Some(v) => {
                        if QUOTED_VALUE_DIRECTIVES.contains(&name.as_str()) {
                            output.push_str(&format!("@{}=\"{}\"", name, v));
                        } else {
                            output.push_str(&format!("@{}={}", name, v));
                        }
                    }
                    None => output.push_str(&format!("@{}", name)),
                }
            }
            other => {
                in_directive = false;
                match other {
                    Line::Comment { text } => output.push_str(text),
                    Line::Whitespace { text } => output.push_str(text),
                    Line::Kv {
                        key,
                        value,
                        quote_type,
                    } => match quote_type {
                        QuoteType::Single => output.push_str(&format!("{}='{}'", key, value)),
                        QuoteType::Double => output.push_str(&format!("{}=\"{}\"", key, value)),
                        QuoteType::Backtick => output.push_str(&format!("{}=`{}`", key, value)),
                        QuoteType::None => output.push_str(&format!("{}={}", key, value)),
                    },
                    Line::Newline => output.push('\n'),
                    _ => {}
                }
            }
        }
    }
    output
}

/// Extract file-level config directives from parsed lines.
/// Only looks at directives before the first KV line.
pub fn extract_file_config(lines: &[Line]) -> FileConfig {
    let mut config = FileConfig::default();

    for line in lines {
        match line {
            Line::Kv { .. } => break, // stop at first variable
            Line::Directive { name, value } => match name.as_str() {
                "provider" => config.provider = value.clone(),
                "key-id" => config.key_id = value.clone(),
                "region" => config.region = value.clone(),
                "default-encrypt" => config.default_encrypt = Some(true),
                "default-plaintext" => config.default_encrypt = Some(false),
                _ => {}
            },
            _ => {}
        }
    }

    config
}

/// Group lines into entries: each Kv gets associated with any directives that precede it.
/// Non-kv lines (comments, whitespace, newlines) that aren't directives are returned as-is
/// in a parallel structure for roundtripping.
pub fn lines_to_entries(lines: &[Line]) -> Vec<Entry> {
    // Detect file-level default encryption directive
    let mut default_encrypt: Option<bool> = None;
    for line in lines {
        match line {
            Line::Directive { name, .. } if name == "default-encrypt" => {
                default_encrypt = Some(true);
                break;
            }
            Line::Directive { name, .. } if name == "default-plaintext" => {
                default_encrypt = Some(false);
                break;
            }
            _ => {}
        }
    }

    let mut entries = Vec::new();
    let mut pending_directives: Vec<(String, Option<String>)> = Vec::new();

    for line in lines {
        match line {
            Line::Directive { name, value } => {
                // Skip file-level config directives from being attached to entries
                if matches!(
                    name.as_str(),
                    "default-encrypt"
                        | "default-plaintext"
                        | "provider"
                        | "key-id"
                        | "region"
                        | "dotsec"
                ) {
                    continue;
                }
                pending_directives.push((name.clone(), value.clone()));
            }
            Line::Kv {
                key,
                value,
                quote_type,
            } => {
                let mut directives = std::mem::take(&mut pending_directives);

                // Apply file-level default if entry has no explicit encrypt/plaintext
                let has_explicit = directives
                    .iter()
                    .any(|(n, _)| n == "encrypt" || n == "plaintext");
                if !has_explicit {
                    if let Some(true) = default_encrypt {
                        directives.insert(0, ("encrypt".to_string(), None));
                    }
                }

                entries.push(Entry {
                    directives,
                    key: key.clone(),
                    value: value.clone(),
                    quote_type: quote_type.clone(),
                });
            }
            // Newlines and whitespace between directives and their kv are fine, skip them.
            // Comments break the directive chain though.
            Line::Comment { .. } => {
                pending_directives.clear();
            }
            _ => {}
        }
    }

    entries
}

/// Validate all entries and collect all errors (directives + values).
pub fn validate_entries(entries: &[Entry]) -> Vec<ValidationError> {
    entries.iter().flat_map(|e| e.validate()).collect()
}

/// Validate entries including shell environment variable overrides.
pub fn validate_entries_with_env(entries: &[Entry]) -> Vec<ValidationError> {
    let mut errors = validate_entries(entries);
    for entry in entries {
        if let Ok(env_val) = std::env::var(&entry.key) {
            errors.extend(entry.validate_env_override(&env_val));
        }
    }
    errors
}

/// Validate entries against an external schema.
///
/// `file_config` carries file-level config (`@default-encrypt`, `@provider`,
/// etc.) parsed via `extract_file_config`. It exists so the validator can
/// recognize directives that `lines_to_entries` synthesized from file-level
/// defaults and skip them when checking for "inline" directives that conflict
/// with the schema. Without it, a clean `.sec` carrying `# @default-encrypt`
/// would produce one false-positive inline-`@encrypt` error per key.
pub fn validate_entries_against_schema(
    entries: &[Entry],
    schema: &Schema,
    file_config: &FileConfig,
) -> Vec<ValidationError> {
    let mut errors = Vec::new();

    let entry_keys: Vec<&str> = entries.iter().map(|e| e.key.as_str()).collect();

    // Check for missing keys (in schema but not in .sec)
    for (_key, schema_entry) in schema.iter() {
        if !entry_keys.contains(&schema_entry.key.as_str()) {
            if schema_entry.has_directive("optional") {
                continue;
            }
            errors.push(ValidationError::error(
                &schema_entry.key,
                "required by schema but missing from .sec file",
            ));
        }
    }

    // Check for extra keys (in .sec but not in schema)
    let schema_keys: Vec<&str> = schema.keys().collect();
    for entry in entries {
        if !schema_keys.contains(&entry.key.as_str()) {
            errors.push(ValidationError::warning(
                &entry.key,
                "not defined in schema",
            ));
        }
    }

    // Error on ANY inline schema directives — mixed state is not allowed.
    //
    // `lines_to_entries` synthesizes `@encrypt`/`@plaintext` from the
    // file-level `@default-encrypt`/`@default-plaintext` directives, so we
    // must not blame the entry for inheriting them. The synthetic case is
    // identified by: (a) the directive matches the file-level default, AND
    // (b) the entry has no explicit override of the opposite kind. If the
    // user wrote a real override (e.g. inline `@plaintext` under file-level
    // `@default-encrypt`), `has_explicit` would be true and the synthetic
    // injection wouldn't have happened — so we'd still see the user's
    // directive and flag it.
    for entry in entries {
        for (name, _) in &entry.directives {
            if SCHEMA_DIRECTIVES.contains(&name.as_str()) {
                let is_synthetic_default = (name == "encrypt"
                    && file_config.default_encrypt == Some(true))
                    || (name == "plaintext" && file_config.default_encrypt == Some(false));
                if is_synthetic_default {
                    continue;
                }
                errors.push(ValidationError::error(
                    &entry.key,
                    format!("inline @{} directive not allowed when schema exists, run `dotsec remove-directives`", name),
                ));
            }
        }
    }

    // Validate each entry against its schema definition
    for entry in entries {
        if let Some(schema_entry) = schema.get(&entry.key) {
            errors.extend(validate_value_against_constraints(
                &entry.key,
                &entry.value,
                schema_entry,
            ));
        }
    }

    errors
}

/// Compare base entries against target entries and report differences.
pub fn diff_entries(base: &[Entry], target: &[Entry]) -> Vec<DiffItem> {
    let mut diffs = Vec::new();

    let base_keys: Vec<&str> = base.iter().map(|e| e.key.as_str()).collect();
    let target_keys: Vec<&str> = target.iter().map(|e| e.key.as_str()).collect();

    // Missing keys (in base but not in target)
    for entry in base {
        if !target_keys.contains(&entry.key.as_str()) {
            diffs.push(DiffItem::MissingKey {
                key: entry.key.clone(),
            });
        }
    }

    // Extra keys (in target but not in base)
    for entry in target {
        if !base_keys.contains(&entry.key.as_str()) {
            diffs.push(DiffItem::ExtraKey {
                key: entry.key.clone(),
            });
        }
    }

    // For keys in both: check directives, values, ordering
    for (base_idx, base_entry) in base.iter().enumerate() {
        if let Some(target_idx) = target.iter().position(|e| e.key == base_entry.key) {
            let target_entry = &target[target_idx];

            // Directive mismatch
            if base_entry.directives != target_entry.directives {
                diffs.push(DiffItem::DirectiveMismatch {
                    key: base_entry.key.clone(),
                    base_directives: base_entry.directives.clone(),
                    target_directives: target_entry.directives.clone(),
                });
            }

            // Value difference (only for non-encrypted entries)
            if !base_entry.has_directive("encrypt") && base_entry.value != target_entry.value {
                diffs.push(DiffItem::ValueDifference {
                    key: base_entry.key.clone(),
                    base_value: base_entry.value.clone(),
                    target_value: target_entry.value.clone(),
                });
            }

            // Ordering difference
            if base_idx != target_idx {
                diffs.push(DiffItem::OrderingDifference {
                    key: base_entry.key.clone(),
                    base_index: base_idx,
                    target_index: target_idx,
                });
            }
        }
    }

    diffs
}

/// Reorder lines in a .sec file to match the key ordering in a schema.
/// File-level directives and leading comments are preserved at the top.
/// Keys not in the schema are appended at the end.
pub fn format_lines_by_schema(lines: &[Line], schema: &Schema) -> Vec<Line> {
    // 1. Separate file-level header (directives + whitespace before first KV or comment) from entries
    let mut header: Vec<Line> = Vec::new();

    for line in lines {
        match line {
            Line::Kv { .. } => {
                break;
            }
            Line::Comment { .. } => {
                break;
            } // comments belong to entries, not header
            _ => {
                header.push(line.clone());
            }
        }
    }

    // 2. Group entries: each KV with its preceding lines (comments, directives, whitespace)
    struct EntryBlock {
        preceding: Vec<Line>, // comments + directives + newlines before the KV
        kv: Line,
        key: String,
    }

    let mut blocks: Vec<EntryBlock> = Vec::new();
    let mut pending: Vec<Line> = Vec::new();
    let header_len = header.len();

    for (i, line) in lines.iter().enumerate() {
        // Skip lines already captured in the header
        if i < header_len {
            continue;
        }

        match line {
            Line::Kv { key, .. } => {
                blocks.push(EntryBlock {
                    preceding: std::mem::take(&mut pending),
                    kv: line.clone(),
                    key: key.clone(),
                });
            }
            _ => {
                // Comments, directives, newlines, whitespace — all travel with the next KV
                pending.push(line.clone());
            }
        }
    }

    // Orphaned trailing lines (comments/newlines after last KV, no following KV)
    let trailing = std::mem::take(&mut pending);

    // 3. Build output: header + entries in schema order + extras
    let mut output = header;

    // Ensure header ends with a blank line
    if !output.is_empty() {
        let ends_with_double_newline = output.len() >= 2
            && matches!(output[output.len() - 1], Line::Newline)
            && matches!(output[output.len() - 2], Line::Newline);
        if !ends_with_double_newline {
            if !matches!(output.last(), Some(Line::Newline)) {
                output.push(Line::Newline);
            }
            output.push(Line::Newline);
        }
    }

    let schema_keys: Vec<&str> = schema.keys().collect();
    let mut used: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut first_entry = true;

    // Emit entries in schema order
    for schema_key in &schema_keys {
        if let Some(block) = blocks.iter().find(|b| b.key == *schema_key) {
            if !first_entry && block.preceding.is_empty() {
                output.push(Line::Newline);
            }
            first_entry = false;
            used.insert(block.key.clone());

            output.extend(block.preceding.clone());
            output.push(block.kv.clone());
            output.push(Line::Newline);
        }
    }

    // Emit entries not in schema (extras) at the end, but hold __DOTSEC_KEY__ for last
    let mut dotsec_key_block: Option<&EntryBlock> = None;
    for block in &blocks {
        if !used.contains(&block.key) {
            if block.key == "__DOTSEC_KEY__" || block.key == "__DOTSEC__" {
                dotsec_key_block = Some(block);
                continue;
            }
            if !first_entry && block.preceding.is_empty() {
                output.push(Line::Newline);
            }
            first_entry = false;

            output.extend(block.preceding.clone());
            output.push(block.kv.clone());
            output.push(Line::Newline);
        }
    }

    // Orphaned trailing lines (comments after last KV)
    if !trailing.is_empty() {
        output.extend(trailing);
    }

    // __DOTSEC_KEY__ always goes at the very end
    if let Some(block) = dotsec_key_block {
        if !first_entry {
            output.push(Line::Newline);
        }
        // Emit its preceding lines (includes "do not edit" comment if present)
        output.extend(block.preceding.clone());
        output.push(block.kv.clone());
        output.push(Line::Newline);
    }

    output
}

/// Get the value of a key from parsed lines.
pub fn get_value(source: &[Line], key: &str) -> Option<String> {
    source.iter().find_map(|line| {
        if let Line::Kv { key: k, value, .. } = line {
            if k == key {
                return Some(value.clone());
            }
        }
        None
    })
}

/// Parse directives from a pest directive pair into Line::Directive items.
/// Shared between parse_dotenv and parse_schema.
fn parse_directive(pair: Pair<Rule>) -> Vec<Line> {
    let mut output = Vec::new();
    for single in pair.into_inner() {
        if single.as_rule() == Rule::single_directive {
            // SAFETY: dotenv.pest guarantees single_directive has exactly one
            // typed child — if a grammar edit ever weakens that, the fuzzer
            // (see fuzz/fuzz_targets/parse_dotenv.rs) will catch the panic.
            let Some(typed) = single.into_inner().next() else {
                continue;
            };
            match typed.as_rule() {
                Rule::flag_directive => {
                    let Some(name_pair) = typed.into_inner().next() else {
                        continue;
                    };
                    output.push(Line::Directive {
                        name: name_pair.as_str().to_string(),
                        value: None,
                    });
                }
                Rule::push_directive => {
                    let value = typed
                        .as_str()
                        .strip_prefix("@push=")
                        .unwrap_or_default()
                        .to_string();
                    output.push(Line::Directive {
                        name: "push".to_string(),
                        value: Some(value),
                    });
                }
                Rule::type_directive => {
                    let value = typed
                        .as_str()
                        .strip_prefix("@type=")
                        .unwrap_or_default()
                        .to_string();
                    output.push(Line::Directive {
                        name: "type".to_string(),
                        value: Some(value),
                    });
                }
                Rule::format_directive => {
                    let value = typed
                        .as_str()
                        .strip_prefix("@format=")
                        .unwrap_or_default()
                        .to_string();
                    output.push(Line::Directive {
                        name: "format".to_string(),
                        value: Some(value),
                    });
                }
                Rule::numeric_directive => {
                    let mut inner = typed.into_inner();
                    let (Some(name_pair), Some(value_pair)) = (inner.next(), inner.next()) else {
                        continue;
                    };
                    output.push(Line::Directive {
                        name: name_pair.as_str().to_string(),
                        value: Some(value_pair.as_str().to_string()),
                    });
                }
                Rule::pattern_directive => {
                    let value = typed
                        .into_inner()
                        .find(|p| p.as_rule() == Rule::pattern_value)
                        .unwrap()
                        .as_str()
                        .to_string();
                    output.push(Line::Directive {
                        name: "pattern".to_string(),
                        value: Some(value),
                    });
                }
                Rule::deprecated_directive => {
                    let message = typed
                        .into_inner()
                        .find(|p| p.as_rule() == Rule::deprecated_message)
                        .map(|p| p.as_str().to_string());
                    output.push(Line::Directive {
                        name: "deprecated".to_string(),
                        value: message,
                    });
                }
                Rule::dotsec_directive => {
                    // Whole inner string between the parens, comma-separated
                    // name=value pairs. The header module parses this further.
                    let raw = typed.as_str();
                    let inner = raw
                        .strip_prefix("@dotsec(")
                        .and_then(|s| s.strip_suffix(')'))
                        .unwrap_or("")
                        .to_string();
                    output.push(Line::Directive {
                        name: "dotsec".to_string(),
                        value: Some(inner),
                    });
                }
                Rule::text_directive => {
                    let mut inner = typed.into_inner();
                    let (Some(name_pair), Some(value_pair)) = (inner.next(), inner.next()) else {
                        continue;
                    };
                    output.push(Line::Directive {
                        name: name_pair.as_str().to_string(),
                        // Trim exactly the blanks the grammar treats as blank
                        // (not Unicode whitespace like `\x0b`), so a value the
                        // grammar accepted can never trim down to "".
                        value: Some(
                            value_pair
                                .as_str()
                                .trim_matches([' ', '\t', '\r'])
                                .to_string(),
                        ),
                    });
                }
                _ => {}
            }
        }
    }
    output
}

/// Parse the .env file source.
pub fn parse_dotenv(source: &str) -> Result<Vec<Line>, Box<pest::error::Error<Rule>>> {
    let mut output: Vec<Line> = Vec::new();

    let pairs = match DotenvLineParser::parse(Rule::env, source) {
        Ok(p) => p,
        Err(e) => {
            // Check if the error might be caused by a bare @directive (missing # prefix)
            // `split_inclusive` keeps the terminator in `line`, so offsets stay
            // exact for `\r\n` too (a `lines()` + 1 count drifts and can land
            // mid-UTF-8 char, making `Position::new` return None).
            let mut offset = 0;
            for line in source.split_inclusive('\n') {
                let trimmed = line.trim();
                if trimmed.starts_with('@') && !trimmed.contains('=') {
                    let pos = pest::Position::new(source, offset)
                        .unwrap_or_else(|| pest::Position::from_start(source));
                    let err = pest::error::Error::<Rule>::new_from_pos(
                        pest::error::ErrorVariant::CustomError {
                            message: format!(
                                "bare directive `{}` — directives must start with `#`, e.g. `# {}`",
                                trimmed, trimmed
                            ),
                        },
                        pos,
                    );
                    return Err(Box::new(err));
                }
                offset += line.len();
            }
            return Err(Box::new(e));
        }
    };
    for pair in pairs {
        match pair.as_rule() {
            Rule::NEW_LINE => {
                output.push(Line::Newline);
            }
            Rule::COMMENT => {
                // Same trailing-`\r` normalization as unquoted values (see
                // `Rule::var` in parse_kv): `#x\r\r\n` would otherwise parse
                // as `#x\r` and lose one `\r` per render/parse cycle.
                output.push(Line::Comment {
                    text: pair.as_str().trim_end_matches('\r').to_string(),
                });
            }
            Rule::directive => {
                output.extend(parse_directive(pair));
            }
            Rule::WHITESPACE => {
                output.push(Line::Whitespace {
                    text: pair.as_str().to_string(),
                });
            }
            Rule::kv => {
                if let Some((key, value, quote_type)) = parse_kv(pair) {
                    output.push(Line::Kv {
                        key,
                        value,
                        quote_type,
                    });
                }
            }
            _ => {}
        }
    }

    Ok(output)
}

/// Parse a schema file source. Schema files have bare keys (no = value) with directives.
pub fn parse_schema(source: &str) -> Result<Schema, Box<pest::error::Error<Rule>>> {
    let mut entries = indexmap::IndexMap::new();
    let mut pending_directives: Vec<(String, Option<String>)> = Vec::new();

    let pairs = DotenvLineParser::parse(Rule::schema, source)?;
    for pair in pairs {
        match pair.as_rule() {
            Rule::directive => {
                for line in parse_directive(pair) {
                    if let Line::Directive { name, value } = line {
                        pending_directives.push((name, value));
                    }
                }
            }
            Rule::schema_key => {
                let key = pair.into_inner().next().unwrap().as_str().to_string();
                let directives = std::mem::take(&mut pending_directives);
                let entry = SchemaEntry {
                    directives,
                    key: key.clone(),
                };
                entries.insert(key, entry);
            }
            Rule::COMMENT => {
                pending_directives.clear();
            }
            _ => {}
        }
    }

    Ok(Schema::new(entries))
}

/// Serialize a schema back to file format.
///
/// File-level directives (`@default-encrypt` / `@default-plaintext`) are
/// rendered as their own header block, separated from the first key by a
/// blank line. `parse_schema` accumulates every directive before the first key
/// onto that key, so the header block reads back into the same in-memory
/// schema (and thus the same canonical bytes / MAC) — it just no longer looks
/// like a per-key directive of the first key.
pub fn schema_to_string(schema: &Schema) -> String {
    fn push_directive_line(output: &mut String, directives: &[&(String, Option<String>)]) {
        output.push_str("# ");
        for (i, (name, value)) in directives.iter().enumerate() {
            if i > 0 {
                output.push(' ');
            }
            match value {
                Some(v) => {
                    if QUOTED_VALUE_DIRECTIVES.contains(&name.as_str()) {
                        output.push_str(&format!("@{}=\"{}\"", name, v));
                    } else {
                        output.push_str(&format!("@{}={}", name, v));
                    }
                }
                None => output.push_str(&format!("@{}", name)),
            }
        }
        output.push('\n');
    }

    let mut output = String::new();
    let mut first = true;

    for (_key, entry) in schema.iter() {
        let mut key_directives: Vec<&(String, Option<String>)> = entry.directives.iter().collect();

        if first {
            // Only a *leading* run of file-level directives on the first
            // entry is hoisted: that's exactly what `parse_schema` yields for a
            // header block, so read-back preserves directive order.
            let leading = key_directives
                .iter()
                .take_while(|(name, _)| SCHEMA_FILE_LEVEL_DIRECTIVES.contains(&name.as_str()))
                .count();
            if leading > 0 {
                let file_level: Vec<_> = key_directives.drain(..leading).collect();
                push_directive_line(&mut output, &file_level);
                output.push('\n');
            }
        } else if !key_directives.is_empty() {
            output.push('\n');
        }
        first = false;

        if !key_directives.is_empty() {
            push_directive_line(&mut output, &key_directives);
        }

        output.push_str(&entry.key);
        output.push('\n');
    }

    output
}

/// Render a schema in canonical form for hashing into the v3 file MAC.
///
/// "Canonical" here means: same *semantic* schema ⇒ same bytes ⇒ same MAC.
/// We drop everything that doesn't change runtime behaviour:
///   - `@description` and `@deprecated` text (purely informational)
///   - Inter-entry whitespace and comment-style formatting
///   - Directive ordering within an entry (sorted by name)
///
/// We keep everything that DOES change behaviour: by default *every* directive
/// the schema grammar parses ends up in the canonical form, except the two
/// explicitly informational ones (`@description`, `@deprecated`). See
/// `SCHEMA_DIRECTIVES` and `SCHEMA_FILE_LEVEL_DIRECTIVES` for the current set
/// — adding a new directive automatically gets it covered by the MAC, which
/// is the safe default.
///
/// Format (intentionally simple, line-oriented, deterministic):
///
/// ```text
/// schema-canonical-v1\n
/// <key>\n
///   @<name>=<value>\n        (sorted by name; flag-only directives use empty value)
///   @<name>=<value>\n
/// <key>\n
///   …
/// ```
///
/// The leading domain tag `schema-canonical-v1` lets us bump the canonicalizer
/// later without colliding with v3 MACs computed against the old form.
pub fn schema_to_canonical_bytes(schema: &Schema) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(b"schema-canonical-v1\n");

    for (key, entry) in schema.iter() {
        out.extend_from_slice(key.as_bytes());
        out.push(b'\n');

        // Sort directives by name. Drop @description/@deprecated — adding docs
        // to a schema entry must not invalidate every teammate's MACs.
        let mut sorted: Vec<&(String, Option<String>)> = entry
            .directives
            .iter()
            .filter(|(name, _)| name != "description" && name != "deprecated")
            .collect();
        sorted.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, value) in &sorted {
            out.extend_from_slice(b"  @");
            out.extend_from_slice(name.as_bytes());
            out.push(b'=');
            if let Some(v) = value {
                out.extend_from_slice(v.as_bytes());
            }
            out.push(b'\n');
        }
    }

    out
}

/// Convert a schema to a JSON Schema object.
pub fn schema_to_json_schema(schema: &Schema) -> serde_json::Value {
    let mut properties = serde_json::Map::new();
    let mut required = Vec::new();

    for (_key, entry) in schema.iter() {
        let mut prop = serde_json::Map::new();

        // Type
        match entry.var_type() {
            Some(VarType::String) => {
                prop.insert("type".into(), "string".into());
            }
            Some(VarType::Number) => {
                prop.insert("type".into(), "number".into());
            }
            Some(VarType::Boolean) => {
                prop.insert("type".into(), "boolean".into());
            }
            Some(VarType::Enum(variants)) => {
                prop.insert("type".into(), "string".into());
                prop.insert(
                    "enum".into(),
                    variants
                        .into_iter()
                        .map(serde_json::Value::String)
                        .collect(),
                );
            }
            None => {
                prop.insert("type".into(), "string".into());
            }
        }

        // Format
        if let Some(fmt) = entry.format_type() {
            let json_format = match fmt {
                FormatType::Email => "email",
                FormatType::Url => "uri",
                FormatType::Uuid => "uuid",
                FormatType::Ipv4 => "ipv4",
                FormatType::Ipv6 => "ipv6",
                FormatType::Date => "date",
                FormatType::Semver => {
                    // No native JSON Schema format — use pattern
                    prop.entry("pattern")
                        .or_insert_with(|| "^\\d+\\.\\d+\\.\\d+".into());
                    ""
                }
            };
            if !json_format.is_empty() {
                prop.insert("format".into(), json_format.into());
            }
        }

        // Pattern
        if let Some(pattern) = entry.pattern() {
            prop.insert("pattern".into(), pattern.into());
        }

        // Numeric constraints
        if let Some(min) = entry.min() {
            prop.insert("minimum".into(), f64_to_json_number(min));
        }
        if let Some(max) = entry.max() {
            prop.insert("maximum".into(), f64_to_json_number(max));
        }

        // Length constraints
        if let Some(min_len) = entry.min_length() {
            prop.insert("minLength".into(), min_len.into());
        }
        if let Some(max_len) = entry.max_length() {
            prop.insert("maxLength".into(), max_len.into());
        }

        // not-empty → minLength: 1
        if entry.has_directive("not-empty") && !prop.contains_key("minLength") {
            prop.insert("minLength".into(), 1.into());
        }

        // Description
        if let Some(desc) = entry.description() {
            prop.insert("description".into(), desc.into());
        }

        // Deprecated
        if let Some(msg) = entry.deprecated_message() {
            prop.insert("deprecated".into(), true.into());
            if let Some(text) = msg {
                prop.entry("description")
                    .and_modify(|v| {
                        if let serde_json::Value::String(existing) = v {
                            *existing = format!("[Deprecated: {}] {}", text, existing);
                        }
                    })
                    .or_insert_with(|| format!("Deprecated: {}", text).into());
            }
        }

        // Required
        if entry.is_required() {
            required.push(serde_json::Value::String(entry.key.clone()));
        }

        properties.insert(entry.key.clone(), serde_json::Value::Object(prop));
    }

    let mut schema_obj = serde_json::Map::new();
    schema_obj.insert(
        "$schema".into(),
        "http://json-schema.org/draft-07/schema#".into(),
    );
    schema_obj.insert("type".into(), "object".into());
    if !required.is_empty() {
        schema_obj.insert("required".into(), serde_json::Value::Array(required));
    }
    schema_obj.insert("properties".into(), serde_json::Value::Object(properties));

    serde_json::Value::Object(schema_obj)
}

/// Generate TypeScript code from a schema (interface + parseEnv function).
pub fn schema_to_typescript(schema: &Schema) -> String {
    let mut out = String::new();
    out.push_str("// Generated by dotsec — do not edit\n\n");

    // --- Interface ---
    out.push_str("export interface Env {\n");
    for (_key, entry) in schema.iter() {
        let ts_type = match entry.var_type() {
            Some(VarType::String) | None => "string".to_string(),
            Some(VarType::Number) => "number".to_string(),
            Some(VarType::Boolean) => "boolean".to_string(),
            Some(VarType::Enum(variants)) => variants
                .iter()
                .map(|v| format!("\"{}\"", js_string_escape(v)))
                .collect::<Vec<_>>()
                .join(" | "),
        };
        let optional = if entry.is_optional() { "?" } else { "" };
        // JSDoc from @description and @deprecated
        let has_desc = entry.description().is_some();
        let has_deprecated = entry.deprecated_message().is_some();
        if has_desc || has_deprecated {
            out.push_str("  /**\n");
            if let Some(desc) = entry.description() {
                for line in jsdoc_escape(desc).lines() {
                    out.push_str(&format!("   * {}\n", line));
                }
            }
            if let Some(msg) = entry.deprecated_message() {
                match msg {
                    Some(text) => {
                        let escaped = jsdoc_escape(text);
                        let mut iter = escaped.lines();
                        if let Some(first) = iter.next() {
                            out.push_str(&format!("   * @deprecated {}\n", first));
                            for line in iter {
                                out.push_str(&format!("   * {}\n", line));
                            }
                        } else {
                            out.push_str("   * @deprecated\n");
                        }
                    }
                    None => out.push_str("   * @deprecated\n"),
                }
            }
            out.push_str("   */\n");
        }
        out.push_str(&format!(
            "  {}{}: {}\n",
            interface_key(&entry.key),
            optional,
            ts_type
        ));
    }
    out.push_str("}\n\n");

    // --- parseEnv function ---
    out.push_str("export function parseEnv(\n");
    out.push_str("  source: Record<string, string | undefined> = process.env\n");
    out.push_str("): Env {\n");
    out.push_str("  const errors: string[] = []\n\n");

    // Required checks
    let required_entries: Vec<&SchemaEntry> = schema
        .iter()
        .map(|(_, e)| e)
        .filter(|e| e.is_required())
        .collect();
    if !required_entries.is_empty() {
        for entry in &required_entries {
            out.push_str(&format!(
                "  if ({access} === undefined) errors.push(\"{key} is required\")\n",
                access = prop_access("source", &entry.key),
                key = js_string_escape(&entry.key)
            ));
        }
        out.push('\n');
    }

    // Validation checks
    for (_key, entry) in schema.iter() {
        let raw_key = &entry.key;
        let k = prop_access("source", raw_key); // expression: source.FOO or source["foo.bar"]
        let key_lit = js_string_escape(raw_key); // for string-literal interpolation
        let mut checks = Vec::new();

        // not-empty
        if entry.has_directive("not-empty") {
            checks.push(format!(
                "  if ({k} !== undefined && {k}.length === 0)\n    errors.push(\"{key} must not be empty\")",
                k = k,
                key = key_lit
            ));
        }

        // type=number validation
        if entry.var_type() == Some(VarType::Number) {
            checks.push(format!(
                "  if ({k} !== undefined && isNaN(Number({k})))\n    errors.push(\"{key} must be a number\")",
                k = k,
                key = key_lit
            ));
            if let Some(min) = entry.min() {
                let min_s = format_f64(min);
                checks.push(format!(
                    "  if ({k} !== undefined && Number({k}) < {min})\n    errors.push(\"{key} must be >= {min}\")",
                    k = k,
                    key = key_lit,
                    min = min_s
                ));
            }
            if let Some(max) = entry.max() {
                let max_s = format_f64(max);
                checks.push(format!(
                    "  if ({k} !== undefined && Number({k}) > {max})\n    errors.push(\"{key} must be <= {max}\")",
                    k = k,
                    key = key_lit,
                    max = max_s
                ));
            }
        }

        // type=boolean validation
        if entry.var_type() == Some(VarType::Boolean) {
            checks.push(format!(
                "  if ({k} !== undefined && ![\"true\", \"false\", \"1\", \"0\"].includes({k}))\n    errors.push(\"{key} must be a boolean (true/false/1/0)\")",
                k = k,
                key = key_lit
            ));
        }

        // enum validation
        if let Some(VarType::Enum(ref variants)) = entry.var_type() {
            let items = variants
                .iter()
                .map(|v| format!("\"{}\"", js_string_escape(v)))
                .collect::<Vec<_>>()
                .join(", ");
            let display = variants
                .iter()
                .map(|v| js_string_escape(v))
                .collect::<Vec<_>>()
                .join(", ");
            // Use double-quoted string (not template literal) so backticks in variants
            // can't break the literal.
            checks.push(format!(
                "  if ({k} !== undefined && ![{items}].includes({k}))\n    errors.push(\"{key} must be one of: {display}\")",
                k = k,
                items = items,
                key = key_lit,
                display = display
            ));
        }

        // format validation
        if let Some(fmt) = entry.format_type() {
            let check = match fmt {
                FormatType::Email => Some(format!(
                    "  if ({k} !== undefined && {k}.length > 0 && !{k}.includes(\"@\"))\n    errors.push(\"{key} must be an email\")",
                    k = k, key = key_lit
                )),
                FormatType::Url => Some(format!(
                    "  if ({k} !== undefined && {k}.length > 0 && !{k}.startsWith(\"http://\") && !{k}.startsWith(\"https://\"))\n    errors.push(\"{key} must be a url\")",
                    k = k, key = key_lit
                )),
                FormatType::Uuid => Some(format!(
                    "  if ({k} !== undefined && {k}.length > 0 && !/^[0-9a-f]{{8}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{4}}-[0-9a-f]{{12}}$/i.test({k}))\n    errors.push(\"{key} must be a uuid\")",
                    k = k, key = key_lit
                )),
                FormatType::Ipv4 => Some(format!(
                    "  if ({k} !== undefined && {k}.length > 0 && !/^((25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.?){{4}}$/.test({k}))\n    errors.push(\"{key} must be an ipv4 address\")",
                    k = k, key = key_lit
                )),
                FormatType::Ipv6 => Some(format!(
                    "  if ({k} !== undefined && {k}.length > 0 && !{k}.includes(\":\"))\n    errors.push(\"{key} must be an ipv6 address\")",
                    k = k, key = key_lit
                )),
                FormatType::Date => Some(format!(
                    "  if ({k} !== undefined && {k}.length > 0 && !/^\\d{{4}}-\\d{{2}}-\\d{{2}}$/.test({k}))\n    errors.push(\"{key} must be a date (YYYY-MM-DD)\")",
                    k = k, key = key_lit
                )),
                FormatType::Semver => Some(format!(
                    "  if ({k} !== undefined && {k}.length > 0 && !/^\\d+\\.\\d+\\.\\d+/.test({k}))\n    errors.push(\"{key} must be a semver (MAJOR.MINOR.PATCH)\")",
                    k = k, key = key_lit
                )),
            };
            if let Some(c) = check {
                checks.push(c);
            }
        }

        // pattern validation. Compile the pattern via the RegExp(string) form so we
        // only need JS string-escaping (no template-literal context). The error
        // message is always a quoted JS string literal — escape accordingly.
        if let Some(pattern) = entry.pattern() {
            checks.push(format!(
                "  if ({k} !== undefined && {k}.length > 0 && !new RegExp(\"{pat}\").test({k}))\n    errors.push(\"{key} must match pattern {pat_display}\")",
                k = k,
                pat = js_string_escape(pattern),
                pat_display = js_string_escape(pattern),
                key = key_lit
            ));
        }

        // min-length / max-length (for strings)
        if let Some(min_len) = entry.min_length() {
            if !entry.has_directive("not-empty") || min_len > 1 {
                checks.push(format!(
                    "  if ({k} !== undefined && {k}.length < {n})\n    errors.push(\"{key} must be at least {n} characters\")",
                    k = k, key = key_lit, n = min_len
                ));
            }
        }
        if let Some(max_len) = entry.max_length() {
            checks.push(format!(
                "  if ({k} !== undefined && {k}.length > {n})\n    errors.push(\"{key} must be at most {n} characters\")",
                k = k, key = key_lit, n = max_len
            ));
        }

        if !checks.is_empty() {
            for check in checks {
                out.push_str(&check);
                out.push('\n');
            }
            out.push('\n');
        }
    }

    // Error throw
    out.push_str("  if (errors.length > 0)\n");
    out.push_str("    throw new Error(`Environment validation failed:\\n${errors.map(e => `  - ${e}`).join(\"\\n\")}`)\n\n");

    // Return object
    out.push_str("  return {\n");
    for (_key, entry) in schema.iter() {
        let raw_key = &entry.key;
        let k = prop_access("source", raw_key);
        let key_for_env_index = js_string_escape(raw_key);
        let is_optional = entry.is_optional();

        let value_expr = match entry.var_type() {
            Some(VarType::Number) => {
                if is_optional {
                    format!("{k} !== undefined ? Number({k}) : undefined", k = k)
                } else {
                    format!("Number({k}!)", k = k)
                }
            }
            Some(VarType::Boolean) => {
                if is_optional {
                    format!(
                        "{k} !== undefined ? {k} === \"true\" || {k} === \"1\" : undefined",
                        k = k
                    )
                } else {
                    format!("{k}! === \"true\" || {k}! === \"1\"", k = k)
                }
            }
            Some(VarType::Enum(_)) => {
                if is_optional {
                    format!(
                        "{k} !== undefined ? {k} as Env[\"{idx}\"] : undefined",
                        k = k,
                        idx = key_for_env_index
                    )
                } else {
                    format!("{k}! as Env[\"{idx}\"]", k = k, idx = key_for_env_index)
                }
            }
            Some(VarType::String) | None => {
                if is_optional {
                    k.clone()
                } else {
                    format!("{k}!", k = k)
                }
            }
        };

        out.push_str(&format!(
            "    {}: {},\n",
            interface_key(raw_key),
            value_expr
        ));
    }
    out.push_str("  }\n");
    out.push_str("}\n");

    out
}

/// Escape a string for safe embedding inside a JavaScript double-quoted string literal.
fn js_string_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Escape text for safe inclusion inside a JSDoc block comment. Sequences that would
/// close the comment (`*/`) are split so the comment stays well-formed. Newlines are
/// preserved so the caller can split into ` * ` continuation lines.
fn jsdoc_escape(s: &str) -> String {
    s.replace("*/", "* /")
}

/// Whether a string is a valid JavaScript identifier (ASCII subset — covers all keys
/// produced by our grammar). Used to decide between `obj.key` and `obj["key"]`.
fn is_js_identifier(s: &str) -> bool {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' || c == '$' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

/// Property-access expression for a JS object. Falls back to bracket notation for
/// keys that are not valid identifiers (eg `spring.datasource.url`).
fn prop_access(base: &str, key: &str) -> String {
    if is_js_identifier(key) {
        format!("{}.{}", base, key)
    } else {
        format!("{}[\"{}\"]", base, js_string_escape(key))
    }
}

/// Interface / object literal property name. Quotes only when the key isn't a valid
/// JS identifier, so the common `FOO_BAR: string` case stays readable.
fn interface_key(key: &str) -> String {
    if is_js_identifier(key) {
        key.to_string()
    } else {
        format!("\"{}\"", js_string_escape(key))
    }
}

/// Convert f64 to a JSON number, using integer representation when possible.
fn f64_to_json_number(v: f64) -> serde_json::Value {
    if v == v.trunc() && v >= i64::MIN as f64 && v <= i64::MAX as f64 {
        serde_json::Value::Number((v as i64).into())
    } else {
        serde_json::Number::from_f64(v).map_or(serde_json::Value::Null, serde_json::Value::Number)
    }
}

/// Format f64 without trailing zeros for codegen output.
fn format_f64(v: f64) -> String {
    if v == v.trunc() {
        format!("{}", v as i64)
    } else {
        format!("{}", v)
    }
}

/// Parse a key-value pair from a pest kv rule.
fn parse_kv(pair: Pair<Rule>) -> Option<(String, String, QuoteType)> {
    if pair.as_rule() != Rule::kv {
        return None;
    }
    // `kv` is non-atomic, so pest interleaves implicit WHITESPACE pairs
    // (`export FOO=bar`, `FOO= bar`, `FOO =bar`). Skip them — otherwise the
    // whitespace pair is taken as key/value and the whole kv is dropped.
    let mut inner = pair
        .into_inner()
        .filter(|p| !matches!(p.as_rule(), Rule::WHITESPACE | Rule::export));
    let key = inner.next()?.as_str().to_string();
    // Value is optional: KEY= (empty) is valid
    match inner.next() {
        Some(value_pair) => {
            let (value, quote_type) = parse_value(value_pair)?;
            Some((key, value, quote_type))
        }
        None => Some((key, String::new(), QuoteType::None)),
    }
}

/// Parse a value, which might be a quoted string or a naked variable.
///
/// Grammar: value -> string -> (string_dq | string_sq | string_bt | var)
/// For quoted: string_dq -> escaped_dq inner_dq escaped_dq
fn parse_value(pair: Pair<Rule>) -> Option<(String, QuoteType)> {
    if pair.as_rule() != Rule::value {
        return None;
    }

    // value -> string (the $ rule makes string a direct child)
    let string_pair = match pair.clone().into_inner().next() {
        Some(p) => p,
        // Naked value with no inner structure
        None => return Some((pair.as_str().to_string(), QuoteType::None)),
    };

    // string -> string_dq | string_sq | string_bt | var
    let variant = string_pair.into_inner().next()?;

    // For quoted strings (string_dq/sq/bt), children are: escaped_quote, inner_XX, escaped_quote
    // For var, the pair itself is the value
    match variant.as_rule() {
        Rule::string_dq => {
            let inner = variant
                .into_inner()
                .find(|p| p.as_rule() == Rule::inner_dq)?;
            Some((inner.as_str().to_string(), QuoteType::Double))
        }
        Rule::string_sq => {
            let inner = variant
                .into_inner()
                .find(|p| p.as_rule() == Rule::inner_sq)?;
            Some((inner.as_str().to_string(), QuoteType::Single))
        }
        Rule::string_bt => {
            let inner = variant
                .into_inner()
                .find(|p| p.as_rule() == Rule::inner_bt)?;
            Some((inner.as_str().to_string(), QuoteType::Backtick))
        }
        Rule::var => {
            // Strip trailing `\r` so a CRLF-terminated unquoted value parses
            // the same as an LF-terminated one. Without this, an input like
            // `foo\r\r\n` parses as value=`foo\r` (NEW_LINE consumes the
            // final `\r\n`), and round-tripping through `lines_to_string`
            // (which emits `\n`) eats another `\r` per cycle until none
            // are left. Quote the value if a literal trailing `\r` matters.
            Some((
                variant.as_str().trim_end_matches('\r').to_string(),
                QuoteType::None,
            ))
        }
        _ => Some((variant.as_str().to_string(), QuoteType::None)),
    }
}

pub fn lines_to_json(lines: &[Line]) -> Result<String, serde_json::Error> {
    let output: HashMap<String, String> = lines
        .iter()
        .filter_map(|line| {
            if let Line::Kv { key, value, .. } = line {
                Some((key.clone(), value.clone()))
            } else {
                None
            }
        })
        .collect();
    serde_json::to_string(&output)
}

fn csv_escape(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

pub fn lines_to_csv(lines: &[Line]) -> Result<String, Box<dyn std::error::Error>> {
    let mut output = String::from("name,value\n");
    for line in lines {
        if let Line::Kv { key, value, .. } = line {
            output.push_str(&format!("{},{}\n", csv_escape(key), csv_escape(value)));
        }
    }
    Ok(output)
}
#[cfg(test)]
mod tests {
    use super::*;
    use types::Severity;

    #[test]
    fn empty_file() {
        let lines = parse_dotenv("").unwrap();
        assert!(lines.is_empty());
    }

    #[test]
    fn simple_kv() {
        let lines = parse_dotenv("FOO=bar\n").unwrap();
        assert!(
            matches!(&lines[0], Line::Kv { key, value, quote_type: QuoteType::None } if key == "FOO" && value == "bar")
        );
    }

    #[test]
    fn empty_value() {
        let lines = parse_dotenv("FOO=\n").unwrap();
        assert!(
            matches!(&lines[0], Line::Kv { key, value, quote_type: QuoteType::None } if key == "FOO" && value.is_empty())
        );
    }

    /// Trailing `\r` in unquoted values is normalized away — without this,
    /// a value like `foo\r\r\n` parses as `foo\r` (`NEW_LINE` consumes the
    /// final `\r\n`), and rendering through `lines_to_string` (which emits
    /// `\n`) eats another `\r` per cycle until none are left. Found by the
    /// `roundtrip` fuzz target.
    #[test]
    fn parse_strips_trailing_cr_from_unquoted_value() {
        let lines = parse_dotenv("FOO=bar\r\r\r\n").unwrap();
        assert!(
            matches!(&lines[0], Line::Kv { key, value, quote_type: QuoteType::None } if key == "FOO" && value == "bar"),
            "expected value=\"bar\" with all trailing \\r stripped, got {:?}",
            lines[0]
        );
    }

    /// Render → parse → render must reach a fixed point after the first
    /// pass — anything else means a value mutates across an encrypt cycle.
    /// This is the invariant the `roundtrip` fuzz target checks.
    #[test]
    fn render_parse_render_is_a_fixed_point_for_trailing_cr() {
        let original = "FOO=bar\r\r\r\n";
        let lines1 = parse_dotenv(original).unwrap();
        let rendered1 = lines_to_string(&lines1);
        let lines2 = parse_dotenv(&rendered1).unwrap();
        let rendered2 = lines_to_string(&lines2);
        assert_eq!(
            rendered1, rendered2,
            "render → parse → render is not a fixed point"
        );
    }

    /// Trailing `\r` IS preserved inside a quoted value — the user opted
    /// in to verbatim bytes by quoting.
    #[test]
    fn quoted_value_preserves_trailing_cr() {
        let lines = parse_dotenv("FOO=\"bar\r\"\n").unwrap();
        assert!(
            matches!(&lines[0], Line::Kv { key, value, quote_type: QuoteType::Double } if key == "FOO" && value == "bar\r"),
            "expected quoted value to preserve trailing \\r, got {:?}",
            lines[0]
        );
    }

    #[test]
    fn empty_value_quoted() {
        let lines = parse_dotenv("FOO=\"\"\n").unwrap();
        assert!(
            matches!(&lines[0], Line::Kv { key, value, quote_type: QuoteType::Double } if key == "FOO" && value.is_empty())
        );
    }

    #[test]
    fn empty_value_roundtrip() {
        let source = "FOO=\n";
        let lines = parse_dotenv(source).unwrap();
        let output = lines_to_string(&lines);
        assert_eq!(output, source);
    }

    #[test]
    fn hyphenated_key() {
        let lines = parse_dotenv("cliff-is=\"something\"\n").unwrap();
        assert!(
            matches!(&lines[0], Line::Kv { key, value, quote_type: QuoteType::Double } if key == "cliff-is" && value == "something")
        );
    }

    #[test]
    fn dotted_key() {
        let lines = parse_dotenv("spring.datasource.url=jdbc:foo\n").unwrap();
        assert!(
            matches!(&lines[0], Line::Kv { key, quote_type: QuoteType::None, .. } if key == "spring.datasource.url")
        );
    }

    #[test]
    fn quoted_values() {
        let lines = parse_dotenv("A=\"hello\"\nB='world'\n").unwrap();
        assert!(
            matches!(&lines[0], Line::Kv { value, quote_type: QuoteType::Double, .. } if value == "hello")
        );
        assert!(
            matches!(&lines[2], Line::Kv { value, quote_type: QuoteType::Single, .. } if value == "world")
        );
    }

    #[test]
    fn bare_directive_hint_with_crlf_and_multibyte_does_not_panic() {
        // Fuzz-found: CRLF line endings made the offset drift onto a
        // non-char-boundary (inside U+00A0), and Position::new(..).unwrap()
        // panicked.
        let result = parse_dotenv("\r\n\r\n\u{a0}\n@");
        assert!(result.is_err());

        let err = parse_dotenv("A=1\r\nB=2\r\n@encrypt\r\n")
            .unwrap_err()
            .to_string();
        assert!(err.contains("bare directive"), "got: {err}");
        assert!(
            err.contains(" --> 3:1"),
            "should point at line 3, got: {err}"
        );
    }

    #[test]
    fn whitespace_around_kv_parts_does_not_drop_the_kv() {
        // Fuzz-found (roundtrip): pest emits implicit WHITESPACE pairs inside
        // the non-atomic `kv` rule, and parse_kv used to treat them as the
        // key/value — silently dropping the whole entry.
        for src in [
            "export FOO=bar\n",
            "FOO= bar\n",
            "FOO =bar\n",
            "FOO = \"bar\"\n",
        ] {
            let lines = parse_dotenv(src).unwrap();
            assert!(
                matches!(&lines[0], Line::Kv { key, value, .. } if key == "FOO" && value == "bar"),
                "{src:?} parsed as {lines:?}"
            );
        }
        let lines = parse_dotenv("A=\"\nR= \\\nA=\"\"").unwrap();
        let r1 = lines_to_string(&lines);
        let r2 = lines_to_string(&parse_dotenv(&r1).expect("render must re-parse"));
        assert_eq!(r1, r2);
    }

    #[test]
    fn export_prefix_needs_a_word_boundary() {
        // Fuzz-found (roundtrip): `exportexport=` parsed as export + key
        // `export`, rendered as `export=`, which no longer parsed.
        let key_of = |src: &str| match &parse_dotenv(src).unwrap()[0] {
            Line::Kv { key, .. } => key.clone(),
            other => panic!("{src:?} => {other:?}"),
        };
        assert_eq!(key_of("exportFOO=bar"), "exportFOO");
        assert_eq!(key_of("export=bar"), "export");
        assert_eq!(key_of("exportexport=x"), "exportexport");
        assert_eq!(key_of("export export=x"), "export");
        assert_eq!(key_of("export\tFOO=bar"), "FOO");
    }

    #[test]
    fn comment_like_unquoted_values_are_kept() {
        // Fuzz-found (roundtrip): pest's implicit COMMENT insertion inside the
        // non-atomic `kv` rule swallowed values starting with `#` or `//` and
        // the whole entry was silently dropped.
        for (src, want) in [
            ("COLOR=#ff0000\n", "#ff0000"),
            ("URL=//cdn.example.com\n", "//cdn.example.com"),
            ("B= #x\n", "#x"),
            ("B=a#x\n", "a#x"),
        ] {
            let lines = parse_dotenv(src).unwrap();
            assert!(
                matches!(&lines[0], Line::Kv { value, .. } if value == want),
                "{src:?} parsed as {lines:?}"
            );
        }
        // Comment after a quoted value is still a separate comment.
        let lines = parse_dotenv("A=\"x\" # note\n").unwrap();
        assert!(matches!(&lines[0], Line::Kv { value, .. } if value == "x"));
        assert!(lines
            .iter()
            .any(|l| matches!(l, Line::Comment { text } if text == "# note")));
    }

    #[test]
    fn blank_text_directive_value_is_rejected() {
        // Fuzz-found (roundtrip): `# @region= ` trimmed to an empty value and
        // rendered as `# @region=`, which no longer parsed.
        for src in [
            "#@region= ",
            "# @region=\t\n",
            "# @region= \r\n",
            "# @region=\r",
        ] {
            assert!(parse_dotenv(src).is_err(), "{src:?} should be rejected");
        }
        let lines = parse_dotenv("# @region= eu-west-1 \nA=b\n").unwrap();
        assert!(matches!(
            &lines[0],
            Line::Directive { name, value: Some(v) } if name == "region" && v == "eu-west-1"
        ));
    }

    #[test]
    fn trailing_cr_in_comment_round_trips() {
        // Fuzz-found (roundtrip): `#\r` + CRLF rendered as `#\r\n`, which
        // re-parsed as `#` + CRLF. Every input that parses must round-trip.
        for src in [
            "#\r\r\n",
            "// x\r\r\r\n",
            "A=b\r\r\nC=d",
            "A='b\r\r\n'",
            "# @owner=x\r\r\n",
        ] {
            if let Ok(lines) = parse_dotenv(src) {
                let r1 = lines_to_string(&lines);
                let r2 = lines_to_string(&parse_dotenv(&r1).expect("render must re-parse"));
                assert_eq!(r1, r2, "not idempotent for {src:?}");
            }
        }
        // Plain CRLF files and mid-value CRs still parse.
        assert!(parse_dotenv("# c\r\nA=b\r\n").is_ok());
        assert!(parse_dotenv("A=b\rc\n").is_ok());
    }

    #[test]
    fn bare_directive_gives_helpful_error() {
        let result = parse_dotenv("@encrypt\nFOO=bar\n");
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(
            err.contains("bare directive"),
            "error should mention bare directive, got: {}",
            err
        );
        assert!(
            err.contains("# @encrypt"),
            "error should suggest fix, got: {}",
            err
        );
    }

    #[test]
    fn regular_comment_preserved() {
        let lines = parse_dotenv("# just a comment\nFOO=bar\n").unwrap();
        assert!(matches!(&lines[0], Line::Comment { text } if text.contains("just a comment")));
    }

    #[test]
    fn directive_no_value() {
        let lines = parse_dotenv("# @encrypt\nFOO=bar\n").unwrap();
        assert!(matches!(&lines[0], Line::Directive { name, value: None } if name == "encrypt"));
        assert!(matches!(&lines[2], Line::Kv { key, .. } if key == "FOO"));
    }

    #[test]
    fn directive_with_value() {
        let lines = parse_dotenv("# @push=aws-ssm\nFOO=bar\n").unwrap();
        assert!(
            matches!(&lines[0], Line::Directive { name, value: Some(val) } if name == "push" && val == "aws-ssm")
        );
    }

    #[test]
    fn directive_with_complex_value() {
        let lines =
            parse_dotenv("# @type=enum(\"development\", \"preview\", \"production\")\nFOO=bar\n")
                .unwrap();
        assert!(
            matches!(&lines[0], Line::Directive { name, value: Some(val) } if name == "type" && val == "enum(\"development\", \"preview\", \"production\")")
        );
    }

    #[test]
    fn directive_with_comma_list() {
        let lines = parse_dotenv("# @push=aws-ssm, aws-secrets-manager\nFOO=bar\n").unwrap();
        assert!(
            matches!(&lines[0], Line::Directive { name, value: Some(val) } if name == "push" && val == "aws-ssm, aws-secrets-manager")
        );
    }

    #[test]
    fn directive_unknown_name_rejected() {
        assert!(parse_dotenv("# @ssm-path=/myapp/production\nFOO=bar\n").is_err());
    }

    #[test]
    fn multiple_directives_before_kv() {
        let lines = parse_dotenv("# @encrypt\n# @push=aws-ssm\nFOO=bar\n").unwrap();
        assert!(matches!(&lines[0], Line::Directive { name, value: None } if name == "encrypt"));
        assert!(
            matches!(&lines[2], Line::Directive { name, value: Some(val) } if name == "push" && val == "aws-ssm")
        );
        assert!(matches!(&lines[4], Line::Kv { key, .. } if key == "FOO"));
    }

    #[test]
    fn mixed_comments_and_directives() {
        let source = "# Regular comment\n# @encrypt\n# @push=aws-ssm\nDB_URL=\"postgres://localhost\"\n\n# no directives\nDEBUG=true\n";
        let lines = parse_dotenv(source).unwrap();

        let directives: Vec<_> = lines
            .iter()
            .filter(|l| matches!(l, Line::Directive { .. }))
            .collect();
        let comments: Vec<_> = lines
            .iter()
            .filter(|l| matches!(l, Line::Comment { .. }))
            .collect();
        let kvs: Vec<_> = lines
            .iter()
            .filter(|l| matches!(l, Line::Kv { .. }))
            .collect();

        assert_eq!(directives.len(), 2);
        assert_eq!(comments.len(), 2);
        assert_eq!(kvs.len(), 2);
    }

    #[test]
    fn roundtrip_with_directives() {
        let source = "# @encrypt\n# @push=aws-ssm\nFOO=\"bar\"\n";
        let lines = parse_dotenv(source).unwrap();
        let output = lines_to_string(&lines);
        assert_eq!(output, source);
    }

    #[test]
    fn lines_to_entries_groups_directives() {
        let source = "# @encrypt\n# @push=aws-ssm\nDB_URL=\"postgres://localhost\"\n\nDEBUG=true\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);

        assert_eq!(entries.len(), 2);

        // First entry has two directives
        assert_eq!(entries[0].key, "DB_URL");
        assert_eq!(entries[0].directives.len(), 2);
        assert!(entries[0].has_directive("encrypt"));
        assert!(entries[0].has_directive("push"));
        assert_eq!(
            entries[0].get_directive("push"),
            Some(&Some("aws-ssm".to_string()))
        );

        // Second entry has no directives
        assert_eq!(entries[1].key, "DEBUG");
        assert_eq!(entries[1].directives.len(), 0);
        assert!(!entries[1].has_directive("encrypt"));
    }

    #[test]
    fn push_target_simple_ssm() {
        let source = "# @push=aws-ssm\nFOO=\"bar\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let targets = entries[0].push_targets();
        assert_eq!(targets, vec![PushTarget::AwsSsm(SsmOptions::default())]);
    }

    #[test]
    fn push_target_ssm_shorthand_rejected() {
        assert!(parse_dotenv("# @push=ssm\nFOO=\"bar\"\n").is_err());
    }

    #[test]
    fn push_target_ssm_with_path() {
        let source = "# @push=aws-ssm(path=\"/myapp/prod\")\nFOO=\"bar\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let targets = entries[0].push_targets();
        assert_eq!(
            targets,
            vec![PushTarget::AwsSsm(SsmOptions {
                path: Some("/myapp/prod".to_string()),
                prefix: None,
            })]
        );
    }

    #[test]
    fn push_target_aws_ssm_with_multiple_params() {
        let source = "# @push=aws-ssm(path=\"/myapp/prod\", prefix=\"MYAPP\")\nFOO=\"bar\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let targets = entries[0].push_targets();
        assert_eq!(
            targets,
            vec![PushTarget::AwsSsm(SsmOptions {
                path: Some("/myapp/prod".to_string()),
                prefix: Some("MYAPP".to_string()),
            })]
        );
    }

    #[test]
    fn push_target_multiple_targets() {
        let source = "# @push=aws-ssm(path=\"/myapp/prod\"), aws-secrets-manager\nFOO=\"bar\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let targets = entries[0].push_targets();
        assert_eq!(
            targets,
            vec![
                PushTarget::AwsSsm(SsmOptions {
                    path: Some("/myapp/prod".to_string()),
                    prefix: None,
                }),
                PushTarget::AwsSecretsManager(SecretsManagerOptions::default()),
            ]
        );
    }

    #[test]
    fn push_target_secrets_manager_canonical() {
        let source = "# @push=aws-secrets-manager\nFOO=\"bar\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let targets = entries[0].push_targets();
        assert_eq!(
            targets,
            vec![PushTarget::AwsSecretsManager(
                SecretsManagerOptions::default()
            )]
        );
    }

    #[test]
    fn push_target_secretsmanager_shorthand_rejected() {
        assert!(parse_dotenv("# @push=secretsmanager\nFOO=\"bar\"\n").is_err());
    }

    #[test]
    fn push_target_secrets_manager_no_prefix_rejected() {
        assert!(parse_dotenv("# @push=secrets-manager\nFOO=\"bar\"\n").is_err());
    }

    #[test]
    fn push_target_aws_secrets_manager_with_path() {
        let source = "# @push=aws-secrets-manager(path=\"/myapp/prod/secrets\")\nFOO=\"bar\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let targets = entries[0].push_targets();
        assert_eq!(
            targets,
            vec![PushTarget::AwsSecretsManager(SecretsManagerOptions {
                path: Some("/myapp/prod/secrets".to_string()),
            })]
        );
    }

    #[test]
    fn push_target_unquoted_params_rejected() {
        assert!(parse_dotenv("# @push=aws-ssm(path=/myapp/prod)\nFOO=\"bar\"\n").is_err());
    }

    #[test]
    fn var_type_string() {
        let source = "# @type=string\nFOO=\"bar\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        assert_eq!(entries[0].var_type(), Some(VarType::String));
    }

    #[test]
    fn var_type_string_quoted_rejected() {
        // Quoting type values is not valid syntax
        assert!(parse_dotenv("# @type=\"string\"\nFOO=\"bar\"\n").is_err());
    }

    #[test]
    fn var_type_number() {
        let source = "# @type=number\nPORT=3000\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        assert_eq!(entries[0].var_type(), Some(VarType::Number));
    }

    #[test]
    fn var_type_boolean() {
        let source = "# @type=boolean\nDEBUG=false\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        assert_eq!(entries[0].var_type(), Some(VarType::Boolean));
    }

    #[test]
    fn var_type_enum_quoted() {
        let source =
            "# @type=enum(\"development\", \"preview\", \"production\")\nNODE_ENV=\"production\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        assert_eq!(
            entries[0].var_type(),
            Some(VarType::Enum(vec![
                "development".to_string(),
                "preview".to_string(),
                "production".to_string(),
            ]))
        );
    }

    #[test]
    fn var_type_enum_unquoted_rejected() {
        // Unquoted enum values are rejected at parse time
        assert!(parse_dotenv(
            "# @type=enum(development, preview, production)\nNODE_ENV=\"production\"\n"
        )
        .is_err());
    }

    #[test]
    fn no_push_targets_when_no_directive() {
        let source = "FOO=\"bar\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        assert_eq!(entries[0].push_targets(), vec![]);
    }

    // --- Validation tests ---

    #[test]
    fn validate_valid_entry() {
        let source = "# @encrypt\n# @type=string\n# @push=aws-ssm(path=\"/myapp\")\nFOO=\"bar\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors = validate_entries(&entries);
        assert!(errors.is_empty(), "expected no errors, got: {:?}", errors);
    }

    // --- Parse-time rejection tests ---
    // These are now caught by the grammar, not by validation.

    #[test]
    fn parse_rejects_unknown_directive() {
        assert!(parse_dotenv("# @bogus\nFOO=\"bar\"\n").is_err());
    }

    #[test]
    fn parse_rejects_encrypt_with_value() {
        assert!(parse_dotenv("# @encrypt=yes\nFOO=\"bar\"\n").is_err());
    }

    #[test]
    fn parse_rejects_type_missing_value() {
        assert!(parse_dotenv("# @type\nFOO=\"bar\"\n").is_err());
    }

    #[test]
    fn parse_rejects_type_invalid_value() {
        assert!(parse_dotenv("# @type=potato\nFOO=\"bar\"\n").is_err());
    }

    #[test]
    fn parse_rejects_type_unquoted_enum() {
        assert!(parse_dotenv("# @type=enum(dev, prod)\nFOO=\"bar\"\n").is_err());
    }

    #[test]
    fn parse_rejects_push_missing_value() {
        assert!(parse_dotenv("# @push\nFOO=\"bar\"\n").is_err());
    }

    #[test]
    fn parse_rejects_push_invalid_target() {
        assert!(parse_dotenv("# @push=gcp-storage\nFOO=\"bar\"\n").is_err());
    }

    #[test]
    fn parse_rejects_mixed_invalid_directives() {
        // Each of these should individually fail to parse
        assert!(parse_dotenv("# @bogus\nFOO=\"bar\"\n").is_err());
        assert!(parse_dotenv("# @encrypt=yes\nFOO=\"bar\"\n").is_err());
        assert!(parse_dotenv("# @push\nBAR=\"baz\"\n").is_err());
    }

    #[test]
    fn validate_error_display() {
        let err = ValidationError::error("API_KEY", "invalid type");
        assert_eq!(format!("{}", err), "API_KEY: invalid type");
    }

    #[test]
    fn validate_warning_display() {
        let err = ValidationError::warning("OLD_KEY", "deprecated");
        assert_eq!(format!("{}", err), "OLD_KEY: [warning] deprecated");
    }

    // --- Value validation tests ---

    #[test]
    fn validate_number_valid() {
        let source = "# @type=number\nPORT=3000\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors = validate_entries(&entries);
        assert!(errors.is_empty());
    }

    #[test]
    fn validate_number_invalid() {
        let source = "# @type=number\nPORT=hello\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors = validate_entries(&entries);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].message.contains("expected number"));
    }

    #[test]
    fn validate_boolean_valid() {
        let source = "# @type=boolean\nDEBUG=false\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors = validate_entries(&entries);
        assert!(errors.is_empty());
    }

    #[test]
    fn validate_boolean_invalid() {
        let source = "# @type=boolean\nDEBUG=yes\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors = validate_entries(&entries);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].message.contains("expected boolean"));
    }

    #[test]
    fn validate_enum_valid() {
        let source = "# @type=enum(\"development\", \"production\")\nNODE_ENV=\"production\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors = validate_entries(&entries);
        assert!(errors.is_empty());
    }

    #[test]
    fn validate_enum_invalid() {
        let source = "# @type=enum(\"development\", \"production\")\nNODE_ENV=\"staging\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors = validate_entries(&entries);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].message.contains("not in enum"));
    }

    #[test]
    fn validate_string_always_valid() {
        let source = "# @type=string\nFOO=literally anything\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors = validate_entries(&entries);
        assert!(errors.is_empty());
    }

    // --- New directive parse tests ---

    #[test]
    fn parse_format_directive() {
        let source = "# @format=email\nFOO=\"test@example.com\"\n";
        let lines = parse_dotenv(source).unwrap();
        assert!(
            matches!(&lines[0], Line::Directive { name, value: Some(val) } if name == "format" && val == "email")
        );
    }

    #[test]
    fn parse_format_invalid_rejected() {
        assert!(parse_dotenv("# @format=potato\nFOO=\"bar\"\n").is_err());
    }

    #[test]
    fn parse_numeric_directives() {
        let source = "# @type=number @min=0 @max=65535\nPORT=3000\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        assert!(entries[0].has_directive("min"));
        assert!(entries[0].has_directive("max"));
        assert_eq!(
            entries[0].get_directive("min"),
            Some(&Some("0".to_string()))
        );
        assert_eq!(
            entries[0].get_directive("max"),
            Some(&Some("65535".to_string()))
        );
    }

    #[test]
    fn parse_min_length_max_length() {
        let source = "# @min-length=1 @max-length=255\nNAME=\"foo\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        assert!(entries[0].has_directive("min-length"));
        assert!(entries[0].has_directive("max-length"));
    }

    #[test]
    fn parse_pattern_directive() {
        let source = "# @pattern=\"^https?://\"\nURL=\"https://example.com\"\n";
        let lines = parse_dotenv(source).unwrap();
        assert!(
            matches!(&lines[0], Line::Directive { name, value: Some(val) } if name == "pattern" && val == "^https?://")
        );
    }

    #[test]
    fn parse_deprecated_no_message() {
        let source = "# @deprecated\nOLD_KEY=\"value\"\n";
        let lines = parse_dotenv(source).unwrap();
        assert!(matches!(&lines[0], Line::Directive { name, value: None } if name == "deprecated"));
    }

    #[test]
    fn parse_deprecated_with_message() {
        let source = "# @deprecated=\"Use NEW_KEY instead\"\nOLD_KEY=\"value\"\n";
        let lines = parse_dotenv(source).unwrap();
        assert!(
            matches!(&lines[0], Line::Directive { name, value: Some(val) } if name == "deprecated" && val == "Use NEW_KEY instead")
        );
    }

    #[test]
    fn parse_optional_directive() {
        let source = "# @optional\nSENTRY_DSN=\"https://sentry.io\"\n";
        let lines = parse_dotenv(source).unwrap();
        assert!(matches!(&lines[0], Line::Directive { name, value: None } if name == "optional"));
    }

    #[test]
    fn parse_not_empty_directive() {
        let source = "# @not-empty\nNAME=\"foo\"\n";
        let lines = parse_dotenv(source).unwrap();
        assert!(matches!(&lines[0], Line::Directive { name, value: None } if name == "not-empty"));
    }

    // --- New directive validation tests ---

    #[test]
    fn validate_format_email_valid() {
        let source = "# @format=email\nADMIN=\"admin@example.com\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors: Vec<_> = validate_entries(&entries)
            .into_iter()
            .filter(|e| e.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty());
    }

    #[test]
    fn validate_format_email_invalid() {
        let source = "# @format=email\nADMIN=\"not-an-email\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors: Vec<_> = validate_entries(&entries)
            .into_iter()
            .filter(|e| e.severity == Severity::Error)
            .collect();
        assert_eq!(errors.len(), 1);
        assert!(errors[0].message.contains("email"));
    }

    #[test]
    fn validate_format_url_valid() {
        let source = "# @format=url\nAPI=\"https://api.example.com\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors: Vec<_> = validate_entries(&entries)
            .into_iter()
            .filter(|e| e.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty());
    }

    #[test]
    fn validate_format_url_invalid() {
        let source = "# @format=url\nAPI=\"ftp://nope\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors: Vec<_> = validate_entries(&entries)
            .into_iter()
            .filter(|e| e.severity == Severity::Error)
            .collect();
        assert_eq!(errors.len(), 1);
    }

    #[test]
    fn validate_format_uuid_valid() {
        let source = "# @format=uuid\nID=\"550e8400-e29b-41d4-a716-446655440000\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors: Vec<_> = validate_entries(&entries)
            .into_iter()
            .filter(|e| e.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty());
    }

    #[test]
    fn validate_format_uuid_invalid() {
        let source = "# @format=uuid\nID=\"not-a-uuid\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors: Vec<_> = validate_entries(&entries)
            .into_iter()
            .filter(|e| e.severity == Severity::Error)
            .collect();
        assert_eq!(errors.len(), 1);
    }

    #[test]
    fn validate_pattern_match() {
        let source = "# @pattern=\"^https?://\"\nURL=\"https://example.com\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors: Vec<_> = validate_entries(&entries)
            .into_iter()
            .filter(|e| e.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty());
    }

    #[test]
    fn validate_pattern_no_match() {
        let source = "# @pattern=\"^https?://\"\nURL=\"ftp://example.com\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors: Vec<_> = validate_entries(&entries)
            .into_iter()
            .filter(|e| e.severity == Severity::Error)
            .collect();
        assert_eq!(errors.len(), 1);
        assert!(errors[0].message.contains("does not match pattern"));
    }

    #[test]
    fn validate_min_max_valid() {
        let source = "# @type=number @min=0 @max=65535\nPORT=3000\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors: Vec<_> = validate_entries(&entries)
            .into_iter()
            .filter(|e| e.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty());
    }

    #[test]
    fn validate_min_violation() {
        let source = "# @type=number @min=1\nPORT=-5\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors: Vec<_> = validate_entries(&entries)
            .into_iter()
            .filter(|e| e.severity == Severity::Error)
            .collect();
        assert_eq!(errors.len(), 1);
        assert!(errors[0].message.contains("less than minimum"));
    }

    #[test]
    fn validate_max_violation() {
        let source = "# @type=number @max=100\nPORT=99999\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors: Vec<_> = validate_entries(&entries)
            .into_iter()
            .filter(|e| e.severity == Severity::Error)
            .collect();
        assert_eq!(errors.len(), 1);
        assert!(errors[0].message.contains("greater than maximum"));
    }

    #[test]
    fn validate_min_length_violation() {
        let source = "# @min-length=5\nNAME=\"ab\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors: Vec<_> = validate_entries(&entries)
            .into_iter()
            .filter(|e| e.severity == Severity::Error)
            .collect();
        assert_eq!(errors.len(), 1);
        assert!(errors[0].message.contains("less than minimum length"));
    }

    #[test]
    fn validate_max_length_violation() {
        let source = "# @max-length=3\nNAME=\"toolong\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors: Vec<_> = validate_entries(&entries)
            .into_iter()
            .filter(|e| e.severity == Severity::Error)
            .collect();
        assert_eq!(errors.len(), 1);
        assert!(errors[0].message.contains("exceeds maximum length"));
    }

    #[test]
    fn validate_not_empty_valid() {
        let source = "# @not-empty\nNAME=\"foo\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors: Vec<_> = validate_entries(&entries)
            .into_iter()
            .filter(|e| e.severity == Severity::Error)
            .collect();
        assert!(errors.is_empty());
    }

    #[test]
    fn validate_not_empty_violation() {
        let source = "# @not-empty\nNAME=\"\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors: Vec<_> = validate_entries(&entries)
            .into_iter()
            .filter(|e| e.severity == Severity::Error)
            .collect();
        assert_eq!(errors.len(), 1);
        assert!(errors[0].message.contains("must not be empty"));
    }

    #[test]
    fn validate_deprecated_warning() {
        let source = "# @deprecated=\"Use NEW_KEY instead\"\nOLD_KEY=\"value\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors = validate_entries(&entries);
        let warnings: Vec<_> = errors
            .iter()
            .filter(|e| e.severity == Severity::Warning)
            .collect();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].message.contains("deprecated"));
        assert!(warnings[0].message.contains("Use NEW_KEY instead"));
    }

    #[test]
    fn validate_deprecated_no_message_warning() {
        let source = "# @deprecated\nOLD_KEY=\"value\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let errors = validate_entries(&entries);
        let warnings: Vec<_> = errors
            .iter()
            .filter(|e| e.severity == Severity::Warning)
            .collect();
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].message == "deprecated");
    }

    // --- Roundtrip tests for new directives ---

    #[test]
    fn roundtrip_pattern() {
        let source = "# @pattern=\"^https?://\"\nURL=\"https://example.com\"\n";
        let lines = parse_dotenv(source).unwrap();
        let output = lines_to_string(&lines);
        assert_eq!(output, source);
    }

    #[test]
    fn roundtrip_deprecated_with_message() {
        let source = "# @deprecated=\"Use NEW_KEY\"\nOLD=\"val\"\n";
        let lines = parse_dotenv(source).unwrap();
        let output = lines_to_string(&lines);
        assert_eq!(output, source);
    }

    #[test]
    fn roundtrip_deprecated_no_message() {
        let source = "# @deprecated\nOLD=\"val\"\n";
        let lines = parse_dotenv(source).unwrap();
        let output = lines_to_string(&lines);
        assert_eq!(output, source);
    }

    #[test]
    fn roundtrip_format() {
        let source = "# @format=email\nADMIN=\"test@example.com\"\n";
        let lines = parse_dotenv(source).unwrap();
        let output = lines_to_string(&lines);
        assert_eq!(output, source);
    }

    #[test]
    fn roundtrip_numeric_directives() {
        let source = "# @type=number @min=0 @max=65535\nPORT=3000\n";
        let lines = parse_dotenv(source).unwrap();
        let output = lines_to_string(&lines);
        assert_eq!(output, source);
    }

    #[test]
    fn roundtrip_optional_not_empty() {
        let source = "# @optional @not-empty\nSENTRY=\"https://sentry.io\"\n";
        let lines = parse_dotenv(source).unwrap();
        let output = lines_to_string(&lines);
        assert_eq!(output, source);
    }

    // --- Schema parse tests ---

    #[test]
    fn parse_schema_simple() {
        let source = "# @type=string\nDATABASE_URL\n\n# @type=number\nPORT\n";
        let schema = parse_schema(source).unwrap();
        assert_eq!(schema.len(), 2);
        let keys: Vec<&str> = schema.keys().collect();
        assert_eq!(keys[0], "DATABASE_URL");
        assert_eq!(keys[1], "PORT");
        assert!(schema.get("DATABASE_URL").unwrap().has_directive("type"));
    }

    #[test]
    fn parse_schema_with_all_directives() {
        let source = "# @default-encrypt\n\n# @type=string @push=aws-ssm @not-empty\nDATABASE_URL\n\n# @type=number @min=0 @max=65535\nPORT\n\n# @type=enum(\"development\", \"production\")\nNODE_ENV\n\n# @optional @format=url\nSENTRY_DSN\n";
        let schema = parse_schema(source).unwrap();
        assert_eq!(schema.len(), 4);
        assert_eq!(schema.get("PORT").unwrap().key, "PORT");
        assert!(schema.get("SENTRY_DSN").unwrap().has_directive("optional"));
    }

    #[test]
    fn schema_roundtrip() {
        let source = "# @type=string @push=aws-ssm\nDATABASE_URL\n\n# @type=number @min=0 @max=65535\nPORT\n\n# @type=enum(\"development\", \"production\")\nNODE_ENV\n";
        let schema = parse_schema(source).unwrap();
        let output = schema_to_string(&schema);
        let reparsed = parse_schema(&output).unwrap();
        assert_eq!(reparsed.len(), schema.len());
        for ((ak, a), (bk, b)) in schema.iter().zip(reparsed.iter()) {
            assert_eq!(ak, bk);
            assert_eq!(a.key, b.key);
            assert_eq!(a.directives, b.directives);
        }
    }

    #[test]
    fn schema_to_string_renders_file_level_directives_as_header_block() {
        let source =
            "# @default-encrypt\n\n# @plaintext @type=number\nPORT\n\n# @type=string\nSECRET\n";
        let schema = parse_schema(source).unwrap();
        // parse_schema attaches the header directive to the first key ...
        assert!(schema.get("PORT").unwrap().has_directive("default-encrypt"));
        // ... but rendering keeps it as its own file-level block.
        let output = schema_to_string(&schema);
        assert_eq!(output, source);
        let reparsed = parse_schema(&output).unwrap();
        assert_eq!(
            schema_to_canonical_bytes(&reparsed),
            schema_to_canonical_bytes(&schema)
        );
    }

    #[test]
    fn schema_get_nonexistent() {
        let source = "# @type=string\nFOO\n";
        let schema = parse_schema(source).unwrap();
        assert!(schema.get("BAR").is_none());
    }

    // --- Schema validation tests ---

    #[test]
    fn schema_validation_missing_required_key() {
        let schema_src = "# @type=string\nDATABASE_URL\n\n# @type=number\nPORT\n";
        let sec_src = "PORT=3000\n";
        let schema = parse_schema(schema_src).unwrap();
        let entries = lines_to_entries(&parse_dotenv(sec_src).unwrap());
        let errors = validate_entries_against_schema(&entries, &schema, &FileConfig::default());
        assert!(errors
            .iter()
            .any(|e| e.key == "DATABASE_URL" && e.severity == Severity::Error));
    }

    #[test]
    fn schema_validation_optional_key_not_error() {
        let schema_src = "# @optional @type=string\nSENTRY_DSN\n\n# @type=number\nPORT\n";
        let sec_src = "PORT=3000\n";
        let schema = parse_schema(schema_src).unwrap();
        let entries = lines_to_entries(&parse_dotenv(sec_src).unwrap());
        let errors = validate_entries_against_schema(&entries, &schema, &FileConfig::default());
        assert!(!errors
            .iter()
            .any(|e| e.key == "SENTRY_DSN" && e.severity == Severity::Error));
    }

    #[test]
    fn schema_validation_extra_key_warning() {
        let schema_src = "# @type=number\nPORT\n";
        let sec_src = "PORT=3000\nEXTRA=foo\n";
        let schema = parse_schema(schema_src).unwrap();
        let entries = lines_to_entries(&parse_dotenv(sec_src).unwrap());
        let errors = validate_entries_against_schema(&entries, &schema, &FileConfig::default());
        assert!(errors
            .iter()
            .any(|e| e.key == "EXTRA" && e.severity == Severity::Warning));
    }

    #[test]
    fn schema_validation_type_mismatch() {
        let schema_src = "# @type=number\nPORT\n";
        let sec_src = "PORT=hello\n";
        let schema = parse_schema(schema_src).unwrap();
        let entries = lines_to_entries(&parse_dotenv(sec_src).unwrap());
        let errors = validate_entries_against_schema(&entries, &schema, &FileConfig::default());
        assert!(errors
            .iter()
            .any(|e| e.key == "PORT" && e.message.contains("expected number")));
    }

    #[test]
    fn schema_validation_inline_directive_error() {
        let schema_src = "# @type=string\nFOO\n";
        let sec_src = "# @type=number\nFOO=\"bar\"\n";
        let schema = parse_schema(schema_src).unwrap();
        let entries = lines_to_entries(&parse_dotenv(sec_src).unwrap());
        let errors = validate_entries_against_schema(&entries, &schema, &FileConfig::default());
        assert!(errors.iter().any(|e| e.key == "FOO"
            && e.severity == Severity::Error
            && e.message.contains("inline @type directive not allowed")));
    }

    // Regression: a .sec with file-level `@default-encrypt` and NO per-key
    // inline directives should validate clean against an external schema.
    // `lines_to_entries` synthesizes `("encrypt", None)` onto every entry
    // when the file declares `@default-encrypt`; the validator must not
    // mistake those synthetic directives for user-written inline ones.
    // See the Pathé Thuis report (2026-06-15): 221-error false positive
    // on a freshly-extracted .sec.prod that was actually clean.
    #[test]
    fn schema_validation_ignores_synthetic_default_encrypt() {
        let schema_src = "# @encrypt\nAWS_ACCOUNT_ID\n\n# @encrypt\nAWS_REGION\n";
        let sec_src = "# @provider=aws @key-id=alias/dotsec @default-encrypt\n\n# AWS account\nAWS_ACCOUNT_ID=\"123\"\n\n# AWS region\nAWS_REGION=\"eu-west-1\"\n";
        let schema = parse_schema(schema_src).unwrap();
        let entries = lines_to_entries(&parse_dotenv(sec_src).unwrap());
        let file_config = extract_file_config(&parse_dotenv(sec_src).unwrap());
        let errors = validate_entries_against_schema(&entries, &schema, &file_config);
        let inline_errors: Vec<_> = errors
            .iter()
            .filter(|e| e.message.contains("inline @encrypt"))
            .collect();
        assert!(
            inline_errors.is_empty(),
            "synthetic @encrypt from file-level @default-encrypt must not surface as an inline-directive error: {:?}",
            inline_errors
        );
    }

    // Counter-test: a TRUE user-written inline `# @plaintext` on a Kv in a
    // file with `@default-encrypt` must still error — that's a real override
    // the user wrote, and the schema owns these decisions when it exists.
    #[test]
    fn schema_validation_user_inline_plaintext_still_errors_with_default_encrypt() {
        let schema_src = "# @encrypt\nFOO\n";
        let sec_src = "# @default-encrypt\n\n# @plaintext\nFOO=\"bar\"\n";
        let schema = parse_schema(schema_src).unwrap();
        let entries = lines_to_entries(&parse_dotenv(sec_src).unwrap());
        let file_config = extract_file_config(&parse_dotenv(sec_src).unwrap());
        let errors = validate_entries_against_schema(&entries, &schema, &file_config);
        assert!(
            errors
                .iter()
                .any(|e| e.message.contains("inline @plaintext")),
            "user-written inline @plaintext must still error: {:?}",
            errors
        );
    }

    // --- File-level default-encrypt tests ---

    #[test]
    fn default_encrypt_applies_to_all_entries() {
        let source = "# @default-encrypt\n\nFOO=\"bar\"\nBAZ=123\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        assert_eq!(entries.len(), 2);
        assert!(entries[0].has_directive("encrypt"));
        assert!(entries[1].has_directive("encrypt"));
    }

    #[test]
    fn default_encrypt_does_not_override_explicit_plaintext() {
        let source = "# @default-encrypt\n\n# @plaintext\nFOO=\"bar\"\nBAZ=123\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        assert_eq!(entries.len(), 2);
        // FOO has explicit @plaintext, should NOT get @encrypt added
        assert!(!entries[0].has_directive("encrypt"));
        assert!(entries[0].has_directive("plaintext"));
        // BAZ has no explicit directive, should get @encrypt from default
        assert!(entries[1].has_directive("encrypt"));
    }

    #[test]
    fn default_plaintext_does_not_add_encrypt() {
        let source = "# @default-plaintext\n\nFOO=\"bar\"\nBAZ=123\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        assert!(!entries[0].has_directive("encrypt"));
        assert!(!entries[1].has_directive("encrypt"));
    }

    #[test]
    fn default_plaintext_does_not_override_explicit_encrypt() {
        let source = "# @default-plaintext\n\n# @encrypt\nSECRET=\"shhh\"\nPORT=3000\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        assert!(entries[0].has_directive("encrypt"));
        assert!(!entries[1].has_directive("encrypt"));
    }

    #[test]
    fn no_default_keeps_behavior_unchanged() {
        let source = "# @encrypt\nFOO=\"bar\"\nBAZ=123\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        assert!(entries[0].has_directive("encrypt"));
        assert!(!entries[1].has_directive("encrypt"));
    }

    // --- Diff tests ---

    #[test]
    fn diff_identical_files() {
        let source = "# @type=string\nFOO=\"bar\"\n\n# @type=number\nPORT=3000\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        let diffs = diff_entries(&entries, &entries);
        assert!(diffs.is_empty());
    }

    #[test]
    fn diff_missing_key() {
        let base = "FOO=\"bar\"\nBAZ=\"qux\"\n";
        let target = "FOO=\"bar\"\n";
        let base_entries = lines_to_entries(&parse_dotenv(base).unwrap());
        let target_entries = lines_to_entries(&parse_dotenv(target).unwrap());
        let diffs = diff_entries(&base_entries, &target_entries);
        assert!(diffs
            .iter()
            .any(|d| matches!(d, DiffItem::MissingKey { key } if key == "BAZ")));
    }

    #[test]
    fn diff_extra_key() {
        let base = "FOO=\"bar\"\n";
        let target = "FOO=\"bar\"\nEXTRA=\"new\"\n";
        let base_entries = lines_to_entries(&parse_dotenv(base).unwrap());
        let target_entries = lines_to_entries(&parse_dotenv(target).unwrap());
        let diffs = diff_entries(&base_entries, &target_entries);
        assert!(diffs
            .iter()
            .any(|d| matches!(d, DiffItem::ExtraKey { key } if key == "EXTRA")));
    }

    #[test]
    fn diff_directive_mismatch() {
        let base = "# @encrypt\n# @type=string\nFOO=\"bar\"\n";
        let target = "# @type=string\nFOO=\"bar\"\n";
        let base_entries = lines_to_entries(&parse_dotenv(base).unwrap());
        let target_entries = lines_to_entries(&parse_dotenv(target).unwrap());
        let diffs = diff_entries(&base_entries, &target_entries);
        assert!(diffs
            .iter()
            .any(|d| matches!(d, DiffItem::DirectiveMismatch { key, .. } if key == "FOO")));
    }

    #[test]
    fn diff_value_difference_non_encrypted() {
        let base = "# @type=number\nPORT=3000\n";
        let target = "# @type=number\nPORT=4000\n";
        let base_entries = lines_to_entries(&parse_dotenv(base).unwrap());
        let target_entries = lines_to_entries(&parse_dotenv(target).unwrap());
        let diffs = diff_entries(&base_entries, &target_entries);
        assert!(diffs
            .iter()
            .any(|d| matches!(d, DiffItem::ValueDifference { key, .. } if key == "PORT")));
    }

    #[test]
    fn diff_no_value_diff_for_encrypted() {
        let base = "# @encrypt\nSECRET=\"aaa\"\n";
        let target = "# @encrypt\nSECRET=\"bbb\"\n";
        let base_entries = lines_to_entries(&parse_dotenv(base).unwrap());
        let target_entries = lines_to_entries(&parse_dotenv(target).unwrap());
        let diffs = diff_entries(&base_entries, &target_entries);
        // Should NOT report value difference for encrypted entries
        assert!(!diffs
            .iter()
            .any(|d| matches!(d, DiffItem::ValueDifference { .. })));
    }

    #[test]
    fn diff_ordering_difference() {
        let base = "FOO=\"1\"\nBAR=\"2\"\n";
        let target = "BAR=\"2\"\nFOO=\"1\"\n";
        let base_entries = lines_to_entries(&parse_dotenv(base).unwrap());
        let target_entries = lines_to_entries(&parse_dotenv(target).unwrap());
        let diffs = diff_entries(&base_entries, &target_entries);
        assert!(diffs
            .iter()
            .any(|d| matches!(d, DiffItem::OrderingDifference { key, .. } if key == "FOO")));
        assert!(diffs
            .iter()
            .any(|d| matches!(d, DiffItem::OrderingDifference { key, .. } if key == "BAR")));
    }

    // --- extract_file_config ---

    #[test]
    fn extract_config_full() {
        let source = "# @provider=aws @key-id=alias/dotsec @region=us-east-1 @default-encrypt\n\nFOO=\"bar\"\n";
        let lines = parse_dotenv(source).unwrap();
        let config = extract_file_config(&lines);
        assert_eq!(config.provider.as_deref(), Some("aws"));
        assert_eq!(config.key_id.as_deref(), Some("alias/dotsec"));
        assert_eq!(config.region.as_deref(), Some("us-east-1"));
        assert_eq!(config.default_encrypt, Some(true));
    }

    #[test]
    fn extract_config_plaintext_default() {
        let source = "# @provider=aws @default-plaintext\n\nFOO=\"bar\"\n";
        let lines = parse_dotenv(source).unwrap();
        let config = extract_file_config(&lines);
        assert_eq!(config.default_encrypt, Some(false));
    }

    #[test]
    fn extract_config_no_config_directives() {
        let source = "FOO=\"bar\"\nBAZ=\"qux\"\n";
        let lines = parse_dotenv(source).unwrap();
        let config = extract_file_config(&lines);
        assert!(config.provider.is_none());
        assert!(config.key_id.is_none());
        assert!(config.region.is_none());
        assert!(config.default_encrypt.is_none());
    }

    #[test]
    fn extract_config_stops_at_first_kv() {
        // Config directives after the first KV should be ignored
        let source = "# @provider=aws\nFOO=\"bar\"\n# @region=eu-west-1\nBAZ=\"qux\"\n";
        let lines = parse_dotenv(source).unwrap();
        let config = extract_file_config(&lines);
        assert_eq!(config.provider.as_deref(), Some("aws"));
        assert!(config.region.is_none()); // after first KV, not picked up
    }

    #[test]
    fn extract_config_does_not_attach_to_entries() {
        let source = "# @provider=aws @key-id=alias/dotsec @region=us-east-1 @default-encrypt\n\n# @plaintext @type=string\nFOO=\"bar\"\n";
        let lines = parse_dotenv(source).unwrap();
        let entries = lines_to_entries(&lines);
        assert_eq!(entries.len(), 1);
        // Entry should have plaintext+type+encrypt (from default), NOT provider/key-id/region
        let dir_names: Vec<&str> = entries[0]
            .directives
            .iter()
            .map(|(n, _)| n.as_str())
            .collect();
        assert!(!dir_names.contains(&"provider"));
        assert!(!dir_names.contains(&"key-id"));
        assert!(!dir_names.contains(&"region"));
        assert!(dir_names.contains(&"plaintext"));
        assert!(dir_names.contains(&"type"));
    }

    #[test]
    fn extract_config_empty_file() {
        let source = "";
        let lines = parse_dotenv(source).unwrap();
        let config = extract_file_config(&lines);
        assert!(config.provider.is_none());
        assert!(config.default_encrypt.is_none());
    }

    #[test]
    fn extract_config_only_directives_no_kvs() {
        let source = "# @provider=aws @key-id=alias/dotsec @region=us-east-1 @default-encrypt\n";
        let lines = parse_dotenv(source).unwrap();
        let config = extract_file_config(&lines);
        assert_eq!(config.provider.as_deref(), Some("aws"));
        assert_eq!(config.default_encrypt, Some(true));
    }

    // --- JSON Schema export tests ---

    #[test]
    fn json_schema_basic_shape() {
        let schema = parse_schema("# @type=string\nFOO\n\n# @type=number\nBAR\n").unwrap();
        let js = schema_to_json_schema(&schema);
        assert_eq!(js["$schema"], "http://json-schema.org/draft-07/schema#");
        assert_eq!(js["type"], "object");
        assert!(js["required"]
            .as_array()
            .unwrap()
            .contains(&serde_json::Value::String("FOO".into())));
        assert_eq!(js["properties"]["FOO"]["type"], "string");
        assert_eq!(js["properties"]["BAR"]["type"], "number");
    }

    #[test]
    fn json_schema_optional_not_required() {
        let schema =
            parse_schema("# @optional @type=string\nFOO\n\n# @type=string\nBAR\n").unwrap();
        let js = schema_to_json_schema(&schema);
        let required = js["required"].as_array().unwrap();
        assert!(!required.contains(&serde_json::Value::String("FOO".into())));
        assert!(required.contains(&serde_json::Value::String("BAR".into())));
    }

    #[test]
    fn json_schema_enum() {
        let schema = parse_schema("# @type=enum(\"a\", \"b\", \"c\")\nFOO\n").unwrap();
        let js = schema_to_json_schema(&schema);
        assert_eq!(js["properties"]["FOO"]["type"], "string");
        let variants = js["properties"]["FOO"]["enum"].as_array().unwrap();
        assert_eq!(variants.len(), 3);
    }

    #[test]
    fn json_schema_boolean() {
        let schema = parse_schema("# @type=boolean\nDEBUG\n").unwrap();
        let js = schema_to_json_schema(&schema);
        assert_eq!(js["properties"]["DEBUG"]["type"], "boolean");
    }

    #[test]
    fn json_schema_format_url() {
        let schema = parse_schema("# @format=url\nAPI\n").unwrap();
        let js = schema_to_json_schema(&schema);
        assert_eq!(js["properties"]["API"]["format"], "uri");
    }

    #[test]
    fn json_schema_format_email() {
        let schema = parse_schema("# @format=email\nADMIN\n").unwrap();
        let js = schema_to_json_schema(&schema);
        assert_eq!(js["properties"]["ADMIN"]["format"], "email");
    }

    #[test]
    fn json_schema_constraints() {
        let schema = parse_schema("# @type=number @min=0 @max=65535\nPORT\n").unwrap();
        let js = schema_to_json_schema(&schema);
        assert_eq!(js["properties"]["PORT"]["minimum"], 0.0);
        assert_eq!(js["properties"]["PORT"]["maximum"], 65535.0);
    }

    #[test]
    fn json_schema_length_constraints() {
        let schema = parse_schema("# @min-length=1 @max-length=255\nNAME\n").unwrap();
        let js = schema_to_json_schema(&schema);
        assert_eq!(js["properties"]["NAME"]["minLength"], 1);
        assert_eq!(js["properties"]["NAME"]["maxLength"], 255);
    }

    #[test]
    fn json_schema_not_empty() {
        let schema = parse_schema("# @not-empty\nFOO\n").unwrap();
        let js = schema_to_json_schema(&schema);
        assert_eq!(js["properties"]["FOO"]["minLength"], 1);
    }

    #[test]
    fn json_schema_pattern() {
        let schema = parse_schema("# @pattern=\"^https?://\"\nURL\n").unwrap();
        let js = schema_to_json_schema(&schema);
        assert_eq!(js["properties"]["URL"]["pattern"], "^https?://");
    }

    #[test]
    fn json_schema_deprecated() {
        let schema = parse_schema("# @deprecated=\"Use NEW_KEY\"\nOLD\n").unwrap();
        let js = schema_to_json_schema(&schema);
        assert_eq!(js["properties"]["OLD"]["deprecated"], true);
        assert!(js["properties"]["OLD"]["description"]
            .as_str()
            .unwrap()
            .contains("Deprecated"));
    }

    #[test]
    fn json_schema_description() {
        let schema = parse_schema("# @description=Database connection string\nDB_URL\n").unwrap();
        let js = schema_to_json_schema(&schema);
        assert_eq!(
            js["properties"]["DB_URL"]["description"],
            "Database connection string"
        );
    }

    // --- TypeScript codegen tests ---

    #[test]
    fn typescript_interface_types() {
        let schema =
            parse_schema("# @type=string\nFOO\n\n# @type=number\nBAR\n\n# @type=boolean\nBAZ\n")
                .unwrap();
        let ts = schema_to_typescript(&schema);
        assert!(ts.contains("FOO: string"));
        assert!(ts.contains("BAR: number"));
        assert!(ts.contains("BAZ: boolean"));
    }

    #[test]
    fn typescript_enum_type() {
        let schema = parse_schema("# @type=enum(\"dev\", \"prod\")\nENV\n").unwrap();
        let ts = schema_to_typescript(&schema);
        assert!(ts.contains("ENV: \"dev\" | \"prod\""));
    }

    #[test]
    fn typescript_optional_field() {
        let schema = parse_schema("# @optional @type=string\nFOO\n").unwrap();
        let ts = schema_to_typescript(&schema);
        assert!(ts.contains("FOO?: string"));
    }

    #[test]
    fn typescript_required_check() {
        let schema = parse_schema("# @type=string\nFOO\n").unwrap();
        let ts = schema_to_typescript(&schema);
        assert!(ts.contains("FOO is required"));
    }

    #[test]
    fn typescript_optional_no_required_check() {
        let schema = parse_schema("# @optional\nFOO\n").unwrap();
        let ts = schema_to_typescript(&schema);
        assert!(!ts.contains("FOO is required"));
    }

    #[test]
    fn typescript_number_cast() {
        let schema = parse_schema("# @type=number\nPORT\n").unwrap();
        let ts = schema_to_typescript(&schema);
        assert!(ts.contains("Number(source.PORT!)"));
    }

    #[test]
    fn typescript_boolean_cast() {
        let schema = parse_schema("# @type=boolean\nDEBUG\n").unwrap();
        let ts = schema_to_typescript(&schema);
        assert!(ts.contains("=== \"true\" || source.DEBUG! === \"1\""));
    }

    #[test]
    fn typescript_enum_cast() {
        let schema = parse_schema("# @type=enum(\"dev\", \"prod\")\nENV\n").unwrap();
        let ts = schema_to_typescript(&schema);
        assert!(ts.contains("as Env[\"ENV\"]"));
    }

    #[test]
    fn typescript_min_max_validation() {
        let schema = parse_schema("# @type=number @min=0 @max=65535\nPORT\n").unwrap();
        let ts = schema_to_typescript(&schema);
        assert!(ts.contains("must be a number"));
        assert!(ts.contains("must be >= 0"));
        assert!(ts.contains("must be <= 65535"));
    }

    #[test]
    fn typescript_not_empty_validation() {
        let schema = parse_schema("# @not-empty\nFOO\n").unwrap();
        let ts = schema_to_typescript(&schema);
        assert!(ts.contains("must not be empty"));
    }

    #[test]
    fn typescript_enum_validation() {
        let schema = parse_schema("# @type=enum(\"a\", \"b\")\nFOO\n").unwrap();
        let ts = schema_to_typescript(&schema);
        assert!(ts.contains("[\"a\", \"b\"].includes"));
    }

    #[test]
    fn typescript_format_url_validation() {
        let schema = parse_schema("# @format=url\nAPI\n").unwrap();
        let ts = schema_to_typescript(&schema);
        assert!(ts.contains("must be a url"));
    }

    #[test]
    fn typescript_pattern_validation() {
        let schema = parse_schema("# @pattern=\"^https?://\"\nURL\n").unwrap();
        let ts = schema_to_typescript(&schema);
        assert!(ts.contains("new RegExp"));
        assert!(ts.contains("must match pattern"));
    }

    #[test]
    fn typescript_has_header() {
        let schema = parse_schema("# @type=string\nFOO\n").unwrap();
        let ts = schema_to_typescript(&schema);
        assert!(ts.starts_with("// Generated by dotsec"));
    }

    #[test]
    fn typescript_has_parseenv_function() {
        let schema = parse_schema("# @type=string\nFOO\n").unwrap();
        let ts = schema_to_typescript(&schema);
        assert!(ts.contains("export function parseEnv("));
        assert!(ts.contains("process.env"));
        assert!(ts.contains("): Env {"));
    }

    #[test]
    fn typescript_error_throw() {
        let schema = parse_schema("# @type=string\nFOO\n").unwrap();
        let ts = schema_to_typescript(&schema);
        assert!(ts.contains("throw new Error(`Environment validation failed"));
    }

    // --- TypeScript codegen safety: dotted keys + escape hardening ---

    #[test]
    fn typescript_dotted_keys_use_bracket_notation() {
        let schema = parse_schema("# @type=string\nspring.datasource.url\n").unwrap();
        let ts = schema_to_typescript(&schema);
        // Dotted key must use bracket notation in property access, not `source.spring.datasource.url`.
        assert!(
            ts.contains("source[\"spring.datasource.url\"]"),
            "expected bracket notation for dotted key, got:\n{}",
            ts
        );
        assert!(
            !ts.contains("source.spring.datasource.url"),
            "must not emit dot-chained access for dotted key, got:\n{}",
            ts
        );
        // Interface property name also quoted.
        assert!(
            ts.contains("\"spring.datasource.url\":"),
            "expected quoted interface key, got:\n{}",
            ts
        );
    }

    #[test]
    fn typescript_hyphenated_keys_use_bracket_notation() {
        let schema = parse_schema("# @type=string\nmy-key\n").unwrap();
        let ts = schema_to_typescript(&schema);
        assert!(ts.contains("source[\"my-key\"]"), "got:\n{}", ts);
        assert!(!ts.contains("source.my-key"), "got:\n{}", ts);
    }

    #[test]
    fn typescript_plain_keys_still_use_dot_notation() {
        // Regression for readability — simple identifier keys keep dot notation.
        let schema = parse_schema("# @type=string\nFOO_BAR\n").unwrap();
        let ts = schema_to_typescript(&schema);
        assert!(ts.contains("source.FOO_BAR"), "got:\n{}", ts);
        assert!(ts.contains("FOO_BAR: string"), "got:\n{}", ts);
    }

    #[test]
    fn typescript_description_with_comment_close_is_neutralized() {
        // `*/` inside a description must not be able to close the JSDoc block.
        let schema = parse_schema("# @description=a */ b\nFOO\n").unwrap();
        let ts = schema_to_typescript(&schema);
        assert!(
            !ts.contains("a */ b"),
            "raw `*/` leaked into output and would close the JSDoc comment:\n{}",
            ts
        );
        assert!(ts.contains("a * / b"), "got:\n{}", ts);
    }

    #[test]
    fn typescript_pattern_with_backslash_is_safe_in_regexp() {
        // Pattern `\d+` must reach codegen as `\\d+` inside the JS string literal so
        // `new RegExp("\\d+")` parses as the intended regex.
        let schema = parse_schema("# @pattern=\"\\d+\"\nNUMERIC\n").unwrap();
        let ts = schema_to_typescript(&schema);
        assert!(ts.contains(r#"new RegExp("\\d+")"#), "got:\n{}", ts);
    }

    #[test]
    fn js_string_escape_handles_all_special_chars() {
        // Direct unit test of the escape helper — easier than building a schema that
        // contains every special byte (the parser does not accept all of them).
        assert_eq!(js_string_escape("plain"), "plain");
        assert_eq!(js_string_escape(r#"with "quote""#), r#"with \"quote\""#);
        assert_eq!(js_string_escape("with \\back"), "with \\\\back");
        assert_eq!(js_string_escape("multi\nline"), "multi\\nline");
        assert_eq!(js_string_escape("tab\there"), "tab\\there");
        assert_eq!(js_string_escape("cr\rhere"), "cr\\rhere");
        assert_eq!(js_string_escape("\x01"), "\\u0001");
    }

    #[test]
    fn is_js_identifier_classifies_keys_correctly() {
        assert!(is_js_identifier("FOO"));
        assert!(is_js_identifier("foo_bar"));
        assert!(is_js_identifier("_underscore"));
        assert!(is_js_identifier("$dollar"));
        assert!(!is_js_identifier("foo.bar"));
        assert!(!is_js_identifier("foo-bar"));
        assert!(!is_js_identifier("1starts_with_digit"));
        assert!(!is_js_identifier(""));
    }

    // --- format_lines_by_schema tests ---

    #[test]
    fn format_preserves_comments_before_entries() {
        let schema = parse_schema("FOO\nBAR\n").unwrap();
        let lines =
            parse_dotenv("# a comment\nFOO=\"1\"\n\n# another comment\nBAR=\"2\"\n").unwrap();
        let formatted = format_lines_by_schema(&lines, &schema);
        let output = lines_to_string(&formatted);
        assert!(output.contains("# a comment"), "comment before FOO lost");
        assert!(
            output.contains("# another comment"),
            "comment before BAR lost"
        );
    }

    #[test]
    fn format_comments_travel_with_entry() {
        // Schema order: BAR, FOO — reverse of file order
        let schema = parse_schema("BAR\nFOO\n").unwrap();
        let lines = parse_dotenv("# foo comment\nFOO=\"1\"\n\n# bar comment\nBAR=\"2\"\n").unwrap();
        let formatted = format_lines_by_schema(&lines, &schema);
        let output = lines_to_string(&formatted);
        // BAR should come first, with its comment
        let bar_pos = output.find("BAR=").unwrap();
        let foo_pos = output.find("FOO=").unwrap();
        assert!(bar_pos < foo_pos, "BAR should come before FOO");
        let bar_comment_pos = output.find("# bar comment").unwrap();
        assert!(bar_comment_pos < bar_pos, "bar comment should precede BAR");
        let foo_comment_pos = output.find("# foo comment").unwrap();
        assert!(foo_comment_pos < foo_pos, "foo comment should precede FOO");
        assert!(
            foo_comment_pos > bar_pos,
            "foo comment should come after BAR"
        );
    }

    #[test]
    fn format_preserves_trailing_comment() {
        let schema = parse_schema("FOO\n").unwrap();
        let lines = parse_dotenv("FOO=\"1\"\n\n# trailing comment\n").unwrap();
        let formatted = format_lines_by_schema(&lines, &schema);
        let output = lines_to_string(&formatted);
        assert!(
            output.contains("# trailing comment"),
            "trailing comment lost"
        );
    }

    #[test]
    fn format_preserves_blank_lines_between_comment_and_kv() {
        let schema = parse_schema("FOO\n").unwrap();
        let lines = parse_dotenv("# section header\n\nFOO=\"1\"\n").unwrap();
        let formatted = format_lines_by_schema(&lines, &schema);
        let output = lines_to_string(&formatted);
        assert!(
            output.contains("# section header\n\nFOO="),
            "blank line between comment and KV lost"
        );
    }

    #[test]
    fn format_dotsec_key_stays_last() {
        let schema = parse_schema("FOO\nBAR\n").unwrap();
        let lines = parse_dotenv("FOO=\"1\"\nBAR=\"2\"\n\n# do not edit the line below, it is managed by dotsec\n__DOTSEC_KEY__=\"wrapped\"\n").unwrap();
        let formatted = format_lines_by_schema(&lines, &schema);
        let output = lines_to_string(&formatted);
        let key_pos = output.find("__DOTSEC_KEY__=").unwrap();
        let bar_pos = output.find("BAR=").unwrap();
        assert!(key_pos > bar_pos, "__DOTSEC_KEY__ should be after BAR");
        assert!(
            output.contains("do not edit"),
            "managed comment should be preserved"
        );
    }

    #[test]
    fn format_basic_reordering() {
        // Schema defines KEY_B then KEY_A; input has KEY_A then KEY_B
        let schema = parse_schema("KEY_B\nKEY_A\n").unwrap();
        let lines = parse_dotenv("KEY_A=\"alpha\"\nKEY_B=\"beta\"\n").unwrap();
        let formatted = format_lines_by_schema(&lines, &schema);
        let output = lines_to_string(&formatted);
        let b_pos = output.find("KEY_B=").unwrap();
        let a_pos = output.find("KEY_A=").unwrap();
        assert!(
            b_pos < a_pos,
            "KEY_B should come before KEY_A after reordering"
        );
    }

    #[test]
    fn format_dotsec_key_always_at_end() {
        // Even if __DOTSEC_KEY__ appears first in input, it should end up last
        let schema = parse_schema("ALPHA\nBETA\n").unwrap();
        let lines =
            parse_dotenv("__DOTSEC_KEY__=\"wrapped_dek\"\nALPHA=\"a\"\nBETA=\"b\"\n").unwrap();
        let formatted = format_lines_by_schema(&lines, &schema);
        let output = lines_to_string(&formatted);
        let key_pos = output.find("__DOTSEC_KEY__=").unwrap();
        let alpha_pos = output.find("ALPHA=").unwrap();
        let beta_pos = output.find("BETA=").unwrap();
        assert!(
            key_pos > alpha_pos,
            "__DOTSEC_KEY__ should come after ALPHA"
        );
        assert!(key_pos > beta_pos, "__DOTSEC_KEY__ should come after BETA");
    }

    #[test]
    fn format_extra_keys_appended_at_end() {
        // Schema only knows about FOO; BAR and BAZ are extras
        let schema = parse_schema("FOO\n").unwrap();
        let lines = parse_dotenv("BAR=\"extra1\"\nFOO=\"known\"\nBAZ=\"extra2\"\n").unwrap();
        let formatted = format_lines_by_schema(&lines, &schema);
        let output = lines_to_string(&formatted);
        let foo_pos = output.find("FOO=").unwrap();
        let bar_pos = output.find("BAR=").unwrap();
        let baz_pos = output.find("BAZ=").unwrap();
        assert!(
            foo_pos < bar_pos,
            "FOO (in schema) should come before BAR (extra)"
        );
        assert!(
            foo_pos < baz_pos,
            "FOO (in schema) should come before BAZ (extra)"
        );
    }

    #[test]
    fn format_header_directives_preserved_at_top() {
        // File-level directives (before any KV or comment) stay at top
        let schema = parse_schema("FOO\n").unwrap();
        // A whitespace-only line before the first comment/KV is a header element
        let lines = vec![
            Line::Whitespace {
                text: "  ".to_string(),
            },
            Line::Newline,
            Line::Comment {
                text: "# a comment".to_string(),
            },
            Line::Newline,
            Line::Kv {
                key: "FOO".to_string(),
                value: "bar".to_string(),
                quote_type: QuoteType::Double,
            },
            Line::Newline,
        ];
        let formatted = format_lines_by_schema(&lines, &schema);
        // The whitespace header lines should appear before FOO
        assert!(matches!(&formatted[0], Line::Whitespace { text: w } if w == "  "));
    }

    #[test]
    fn format_orphaned_trailing_lines_preserved() {
        let schema = parse_schema("FOO\n").unwrap();
        let lines = parse_dotenv("FOO=\"1\"\n\n# orphaned trailing comment\n").unwrap();
        let formatted = format_lines_by_schema(&lines, &schema);
        let output = lines_to_string(&formatted);
        assert!(
            output.contains("# orphaned trailing comment"),
            "orphaned trailing comment should be preserved"
        );
    }

    #[test]
    fn format_empty_schema() {
        // Empty schema: all keys become extras, order preserved
        let schema = Schema::default();
        let lines = parse_dotenv("A=\"1\"\nB=\"2\"\n").unwrap();
        let formatted = format_lines_by_schema(&lines, &schema);
        let output = lines_to_string(&formatted);
        assert!(output.contains("A="));
        assert!(output.contains("B="));
    }

    #[test]
    fn format_empty_lines_input() {
        let schema = parse_schema("FOO\n").unwrap();
        let lines: Vec<Line> = vec![];
        let formatted = format_lines_by_schema(&lines, &schema);
        assert!(formatted.is_empty());
    }

    // --- Schema IndexMap uniqueness ---

    #[test]
    fn schema_duplicate_key_replaced() {
        let src = "# @type=string\nFOO\n\n# @type=number\nFOO\n";
        let schema = parse_schema(src).unwrap();
        assert_eq!(schema.len(), 1);
        let entry = schema.get("FOO").unwrap();
        assert_eq!(entry.var_type(), Some(VarType::Number));
    }

    #[test]
    fn schema_insert_replaces_existing() {
        let mut schema = parse_schema("# @type=string\nFOO\n").unwrap();
        assert_eq!(schema.get("FOO").unwrap().var_type(), Some(VarType::String));
        schema.insert(SchemaEntry {
            directives: vec![("type".into(), Some("number".into()))],
            key: "FOO".into(),
        });
        assert_eq!(schema.len(), 1);
        assert_eq!(schema.get("FOO").unwrap().var_type(), Some(VarType::Number));
    }

    #[test]
    fn schema_preserves_insertion_order() {
        let src = "A\nB\nC\n";
        let schema = parse_schema(src).unwrap();
        let keys: Vec<&str> = schema.keys().collect();
        assert_eq!(keys, vec!["A", "B", "C"]);
    }

    // --- Inline vs schema validation integration tests ---

    #[test]
    fn inline_and_schema_validation_produce_same_errors() {
        // Inline: @type=number @min=0 @max=100 with value 999 (exceeds max)
        let inline_src = "# @type=number @min=0 @max=100\nPORT=999\n";
        let inline_lines = parse_dotenv(inline_src).unwrap();
        let inline_entries = lines_to_entries(&inline_lines);
        let inline_errors: Vec<_> = validate_entries(&inline_entries)
            .into_iter()
            .filter(|e| e.severity == Severity::Error)
            .collect();

        // Schema: same directives on bare key
        let schema_src = "# @type=number @min=0 @max=100\nPORT\n";
        let schema = parse_schema(schema_src).unwrap();
        let sec_src = "PORT=999\n";
        let sec_lines = parse_dotenv(sec_src).unwrap();
        let sec_entries = lines_to_entries(&sec_lines);
        let schema_errors: Vec<_> =
            validate_entries_against_schema(&sec_entries, &schema, &FileConfig::default())
                .into_iter()
                .filter(|e| e.severity == Severity::Error)
                .collect();

        // Both should produce the same number of errors with the same key
        assert!(!inline_errors.is_empty(), "inline should produce errors");
        assert!(!schema_errors.is_empty(), "schema should produce errors");
        assert_eq!(inline_errors.len(), schema_errors.len());
        assert_eq!(inline_errors[0].key, schema_errors[0].key);
        assert!(inline_errors[0].message.contains("greater than maximum"));
        assert!(schema_errors[0].message.contains("greater than maximum"));
    }

    #[test]
    fn inline_and_schema_validation_both_pass_valid() {
        // Inline: @type=number @min=0 @max=100 with valid value 50
        let inline_src = "# @type=number @min=0 @max=100\nPORT=50\n";
        let inline_lines = parse_dotenv(inline_src).unwrap();
        let inline_entries = lines_to_entries(&inline_lines);
        let inline_errors: Vec<_> = validate_entries(&inline_entries)
            .into_iter()
            .filter(|e| e.severity == Severity::Error)
            .collect();

        // Schema: same directives
        let schema_src = "# @type=number @min=0 @max=100\nPORT\n";
        let schema = parse_schema(schema_src).unwrap();
        let sec_src = "PORT=50\n";
        let sec_lines = parse_dotenv(sec_src).unwrap();
        let sec_entries = lines_to_entries(&sec_lines);
        let schema_errors: Vec<_> =
            validate_entries_against_schema(&sec_entries, &schema, &FileConfig::default())
                .into_iter()
                .filter(|e| e.severity == Severity::Error)
                .collect();

        assert!(
            inline_errors.is_empty(),
            "inline should pass: {:?}",
            inline_errors
        );
        assert!(
            schema_errors.is_empty(),
            "schema should pass: {:?}",
            schema_errors
        );
    }

    #[test]
    fn schema_catches_missing_required_keys() {
        let schema_src = "# @type=string\nFOO\n\n# @type=string\nBAR\n\n# @type=string\nBAZ\n";
        let schema = parse_schema(schema_src).unwrap();
        // .sec only has FOO and BAR
        let sec_src = "FOO=\"hello\"\nBAR=\"world\"\n";
        let sec_lines = parse_dotenv(sec_src).unwrap();
        let sec_entries = lines_to_entries(&sec_lines);
        let errors = validate_entries_against_schema(&sec_entries, &schema, &FileConfig::default());
        let missing: Vec<_> = errors
            .iter()
            .filter(|e| e.key == "BAZ" && e.severity == Severity::Error)
            .collect();
        assert_eq!(missing.len(), 1);
        assert!(missing[0]
            .message
            .contains("required by schema but missing"));
    }

    #[test]
    fn schema_warns_on_extra_keys() {
        let schema_src = "# @type=string\nFOO\n";
        let schema = parse_schema(schema_src).unwrap();
        // .sec has FOO and BAR (BAR not in schema)
        let sec_src = "FOO=\"hello\"\nBAR=\"extra\"\n";
        let sec_lines = parse_dotenv(sec_src).unwrap();
        let sec_entries = lines_to_entries(&sec_lines);
        let errors = validate_entries_against_schema(&sec_entries, &schema, &FileConfig::default());
        let extra: Vec<_> = errors
            .iter()
            .filter(|e| e.key == "BAR" && e.severity == Severity::Warning)
            .collect();
        assert_eq!(extra.len(), 1);
        assert!(extra[0].message.contains("not defined in schema"));
    }

    #[test]
    fn schema_errors_on_inline_directives_when_schema_exists() {
        // Schema defines @type=number for PORT
        let schema_src = "# @type=number\nPORT\n";
        let schema = parse_schema(schema_src).unwrap();
        // .sec has inline @type=string AND PORT=3000
        let sec_src = "# @type=string\nPORT=3000\n";
        let sec_lines = parse_dotenv(sec_src).unwrap();
        let sec_entries = lines_to_entries(&sec_lines);
        let errors = validate_entries_against_schema(&sec_entries, &schema, &FileConfig::default());

        // Should error about inline directive — mixed state not allowed
        let inline_errors: Vec<_> = errors
            .iter()
            .filter(|e| {
                e.key == "PORT"
                    && e.severity == Severity::Error
                    && e.message.contains("inline @type directive not allowed")
            })
            .collect();
        assert_eq!(inline_errors.len(), 1);
    }

    #[test]
    fn schema_optional_key_not_reported_missing() {
        let schema_src = "# @optional\nSENTRY_DSN\n\n# @type=number\nPORT\n";
        let schema = parse_schema(schema_src).unwrap();
        // .sec only has PORT, missing SENTRY_DSN
        let sec_src = "PORT=3000\n";
        let sec_lines = parse_dotenv(sec_src).unwrap();
        let sec_entries = lines_to_entries(&sec_lines);
        let errors = validate_entries_against_schema(&sec_entries, &schema, &FileConfig::default());
        // SENTRY_DSN should NOT be reported as missing
        let sentry_errors: Vec<_> = errors
            .iter()
            .filter(|e| e.key == "SENTRY_DSN" && e.severity == Severity::Error)
            .collect();
        assert!(
            sentry_errors.is_empty(),
            "optional key should not be an error: {:?}",
            sentry_errors
        );
    }

    #[test]
    fn format_then_validate_roundtrip() {
        // Schema defines keys in order: C, B, A
        let schema_src = "# @type=number\nC\n\n# @type=number\nB\n\n# @type=number\nA\n";
        let schema = parse_schema(schema_src).unwrap();
        // .sec has keys A=1, B=2, C=3 (different order)
        let sec_src = "A=1\nB=2\nC=3\n";
        let sec_lines = parse_dotenv(sec_src).unwrap();

        // Format lines by schema order
        let formatted = format_lines_by_schema(&sec_lines, &schema);
        let formatted_str = lines_to_string(&formatted);

        // Verify reordering: C should come before B, B before A
        let c_pos = formatted_str.find("C=").unwrap();
        let b_pos = formatted_str.find("B=").unwrap();
        let a_pos = formatted_str.find("A=").unwrap();
        assert!(c_pos < b_pos, "C should come before B");
        assert!(b_pos < a_pos, "B should come before A");

        // Re-parse and validate -- should still pass
        let reparsed = parse_dotenv(&formatted_str).unwrap();
        let entries = lines_to_entries(&reparsed);
        let errors: Vec<_> =
            validate_entries_against_schema(&entries, &schema, &FileConfig::default())
                .into_iter()
                .filter(|e| e.severity == Severity::Error)
                .collect();
        assert!(
            errors.is_empty(),
            "roundtrip should still validate: {:?}",
            errors
        );
    }

    #[test]
    fn schema_to_json_schema_number_with_min_max() {
        // Create schema with @type=number @min=0 @max=100
        let schema_src = "# @type=number @min=0 @max=100\nPORT\n";
        let schema = parse_schema(schema_src).unwrap();
        let js = schema_to_json_schema(&schema);

        assert_eq!(js["properties"]["PORT"]["type"], "number");
        assert_eq!(js["properties"]["PORT"]["minimum"], 0);
        assert_eq!(js["properties"]["PORT"]["maximum"], 100);
    }

    #[test]
    fn schema_to_typescript_produces_valid_types() {
        let schema_src = concat!(
            "# @type=string\nSTR_VAR\n\n",
            "# @type=number\nNUM_VAR\n\n",
            "# @type=boolean\nBOOL_VAR\n\n",
            "# @type=enum(\"a\", \"b\")\nENUM_VAR\n",
        );
        let schema = parse_schema(schema_src).unwrap();
        let ts = schema_to_typescript(&schema);

        assert!(ts.contains("STR_VAR: string"), "should have string type");
        assert!(ts.contains("NUM_VAR: number"), "should have number type");
        assert!(ts.contains("BOOL_VAR: boolean"), "should have boolean type");
        assert!(
            ts.contains("ENUM_VAR: \"a\" | \"b\""),
            "should have enum union type"
        );
    }

    // --- validate_value_against_constraints tests ---

    #[test]
    fn validate_value_against_constraints_rejects_value() {
        let schema_entry = SchemaEntry {
            directives: vec![
                ("type".into(), Some("number".into())),
                ("min".into(), Some("0".into())),
                ("max".into(), Some("100".into())),
            ],
            key: "PORT".into(),
        };
        let errors = validate_value_against_constraints("PORT", "999", &schema_entry);
        let real_errors: Vec<_> = errors
            .iter()
            .filter(|e| e.severity == Severity::Error)
            .collect();
        assert_eq!(real_errors.len(), 1);
        assert!(real_errors[0].message.contains("greater than maximum"));
    }

    #[test]
    fn validate_value_against_constraints_accepts_value() {
        let schema_entry = SchemaEntry {
            directives: vec![
                ("type".into(), Some("number".into())),
                ("min".into(), Some("0".into())),
                ("max".into(), Some("100".into())),
            ],
            key: "PORT".into(),
        };
        let errors = validate_value_against_constraints("PORT", "50", &schema_entry);
        let real_errors: Vec<_> = errors
            .iter()
            .filter(|e| e.severity == Severity::Error)
            .collect();
        assert!(real_errors.is_empty());
    }

    // --- csv_escape ---

    #[test]
    fn csv_escape_plain() {
        assert_eq!(csv_escape("hello"), "hello");
    }

    #[test]
    fn csv_escape_comma() {
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
    }

    #[test]
    fn csv_escape_quotes() {
        assert_eq!(csv_escape("say \"hi\""), "\"say \"\"hi\"\"\"");
    }

    #[test]
    fn csv_escape_newline() {
        assert_eq!(csv_escape("line1\nline2"), "\"line1\nline2\"");
    }

    #[test]
    fn csv_escape_carriage_return() {
        assert_eq!(csv_escape("line1\rline2"), "\"line1\rline2\"");
    }

    // --- lines_to_json ---

    #[test]
    fn lines_to_json_flat_object() {
        let lines = vec![
            Line::Kv {
                key: "FOO".into(),
                value: "bar".into(),
                quote_type: QuoteType::None,
            },
            Line::Newline,
            Line::Kv {
                key: "BAZ".into(),
                value: "qux".into(),
                quote_type: QuoteType::None,
            },
        ];
        let json = lines_to_json(&lines).unwrap();
        let parsed: HashMap<String, String> = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.get("FOO").unwrap(), "bar");
        assert_eq!(parsed.get("BAZ").unwrap(), "qux");
        assert_eq!(parsed.len(), 2);
    }

    #[test]
    fn lines_to_json_ignores_non_kv() {
        let lines = vec![
            Line::Comment {
                text: "# a comment".into(),
            },
            Line::Newline,
            Line::Kv {
                key: "X".into(),
                value: "1".into(),
                quote_type: QuoteType::None,
            },
        ];
        let json = lines_to_json(&lines).unwrap();
        let parsed: HashMap<String, String> = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed.get("X").unwrap(), "1");
    }

    // --- lines_to_csv ---

    #[test]
    fn lines_to_csv_basic() {
        let lines = vec![
            Line::Kv {
                key: "FOO".into(),
                value: "bar".into(),
                quote_type: QuoteType::None,
            },
            Line::Newline,
            Line::Kv {
                key: "BAZ".into(),
                value: "qux".into(),
                quote_type: QuoteType::None,
            },
        ];
        let csv = lines_to_csv(&lines).unwrap();
        assert_eq!(csv, "name,value\nFOO,bar\nBAZ,qux\n");
    }

    #[test]
    fn lines_to_csv_escapes_special_chars() {
        let lines = vec![Line::Kv {
            key: "HOSTS".into(),
            value: "a,b,c".into(),
            quote_type: QuoteType::None,
        }];
        let csv = lines_to_csv(&lines).unwrap();
        assert_eq!(csv, "name,value\nHOSTS,\"a,b,c\"\n");
    }

    // --- schema_to_canonical_bytes ---

    #[test]
    fn canonical_starts_with_domain_tag() {
        let schema = parse_schema("# @encrypt @type=string\nDB_URL\n").unwrap();
        let bytes = schema_to_canonical_bytes(&schema);
        assert!(bytes.starts_with(b"schema-canonical-v1\n"));
    }

    #[test]
    fn canonical_drops_description() {
        // Adding a description must not change the canonical form — purely informational.
        let a = parse_schema("# @encrypt @type=string\nDB_URL\n").unwrap();
        let b =
            parse_schema("# @encrypt @type=string @description=\"connection string\"\nDB_URL\n")
                .unwrap();
        assert_eq!(schema_to_canonical_bytes(&a), schema_to_canonical_bytes(&b));
    }

    #[test]
    fn canonical_drops_deprecated() {
        // Same for @deprecated annotations.
        let a = parse_schema("# @type=string\nOLD_KEY\n").unwrap();
        let b = parse_schema("# @type=string @deprecated=\"use NEW_KEY\"\nOLD_KEY\n").unwrap();
        assert_eq!(schema_to_canonical_bytes(&a), schema_to_canonical_bytes(&b));
    }

    #[test]
    fn canonical_sorts_directives_within_entry() {
        // Directive order in the source file must not affect the hash —
        // a teammate reordering with their editor's formatter shouldn't break MACs.
        let a = parse_schema("# @encrypt @type=string @optional\nFOO\n").unwrap();
        let b = parse_schema("# @optional @type=string @encrypt\nFOO\n").unwrap();
        assert_eq!(schema_to_canonical_bytes(&a), schema_to_canonical_bytes(&b));
    }

    #[test]
    fn canonical_changes_when_type_changes() {
        // Semantic edits must invalidate the hash — that's the whole point.
        let a = parse_schema("# @type=number @max=65535\nPORT\n").unwrap();
        let b = parse_schema("# @type=string\nPORT\n").unwrap();
        assert_ne!(schema_to_canonical_bytes(&a), schema_to_canonical_bytes(&b));
    }

    #[test]
    fn canonical_changes_when_encrypt_toggled() {
        let a = parse_schema("# @encrypt @type=string\nSECRET\n").unwrap();
        let b = parse_schema("# @type=string\nSECRET\n").unwrap();
        assert_ne!(schema_to_canonical_bytes(&a), schema_to_canonical_bytes(&b));
    }

    #[test]
    fn canonical_changes_when_push_target_changes() {
        let a = parse_schema("# @push=aws-ssm\nKEY\n").unwrap();
        let b = parse_schema("# @push=aws-secrets-manager\nKEY\n").unwrap();
        assert_ne!(schema_to_canonical_bytes(&a), schema_to_canonical_bytes(&b));
    }

    #[test]
    fn canonical_changes_when_max_changes() {
        // Validation-rule changes count as semantic.
        let a = parse_schema("# @type=number @max=65535\nPORT\n").unwrap();
        let b = parse_schema("# @type=number @max=8080\nPORT\n").unwrap();
        assert_ne!(schema_to_canonical_bytes(&a), schema_to_canonical_bytes(&b));
    }

    #[test]
    fn canonical_changes_when_key_added() {
        let a = parse_schema("# @type=string\nA\n").unwrap();
        let b = parse_schema("# @type=string\nA\n\n# @type=string\nB\n").unwrap();
        assert_ne!(schema_to_canonical_bytes(&a), schema_to_canonical_bytes(&b));
    }

    #[test]
    fn canonical_deterministic_across_calls() {
        let schema =
            parse_schema("# @encrypt @type=string\nDB_URL\n\n# @type=number\nPORT\n").unwrap();
        assert_eq!(
            schema_to_canonical_bytes(&schema),
            schema_to_canonical_bytes(&schema)
        );
    }

    #[test]
    fn canonical_keeps_entry_order() {
        // Schema entry order is preserved in the canonical form (we MAC the .sec
        // file's entry order separately, so consistency matters).
        let schema = parse_schema("# @type=string\nZEBRA\n\n# @type=string\nAPPLE\n").unwrap();
        let s = String::from_utf8(schema_to_canonical_bytes(&schema)).unwrap();
        let zebra_pos = s.find("ZEBRA").unwrap();
        let apple_pos = s.find("APPLE").unwrap();
        assert!(zebra_pos < apple_pos);
    }
}
