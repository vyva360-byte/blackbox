// SPDX-License-Identifier: Apache-2.0
//! Embedded policy presets. The YAML files in `examples/` are the single source
//! of truth and are compiled into the binary with `include_str!`.

/// Log-only profile: records everything, never blocks, never redacts.
pub const OBSERVE_YAML: &str = include_str!("../../../examples/blackbox.observe.yaml");

/// Default profile: redacts secrets, caps spend and pauses catastrophic actions
/// for human approval.
pub const BALANCED_YAML: &str = include_str!("../../../examples/blackbox.balanced.yaml");

/// Zero-trust profile: blocks destructive/high-blast-radius actions outright.
pub const STRICT_YAML: &str = include_str!("../../../examples/blackbox.strict.yaml");

/// Return the embedded YAML for a preset name (`observe`, `balanced`, `strict`).
/// Lookup is case-insensitive and ignores surrounding whitespace.
pub fn preset_yaml(name: &str) -> Option<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "observe" => Some(OBSERVE_YAML),
        "balanced" => Some(BALANCED_YAML),
        "strict" => Some(STRICT_YAML),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preset_lookup_is_case_insensitive() {
        assert_eq!(preset_yaml("Balanced"), Some(BALANCED_YAML));
        assert_eq!(preset_yaml(" STRICT "), Some(STRICT_YAML));
        assert_eq!(preset_yaml("observe"), Some(OBSERVE_YAML));
        assert_eq!(preset_yaml("nope"), None);
    }
}
