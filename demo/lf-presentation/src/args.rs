// Copyright (c) 2026 Cloudflare, Inc.
// Licensed under the Apache 2.0 license found in the LICENSE file or at:
//     https://opensource.org/licenses/Apache-2.0

//! Minimal `--name value` / `--name=value` flag parsing, similarly to the
//! `mdoc-issuance-cli`'s `credential-tool::args::FlagSet`.

use std::collections::HashMap;

enum Kind {
    Str(&'static str),
    Bool(bool),
}

struct Spec {
    name: &'static str,
    kind: Kind,
    usage: &'static str,
}

pub enum ParseOutcome {
    Ok,
    HelpRequested,
    Error(String),
}

pub struct FlagSet {
    prog: &'static str,
    specs: Vec<Spec>,
    values: HashMap<String, String>,
}

impl FlagSet {
    pub fn new(prog: &'static str) -> Self {
        FlagSet {
            prog,
            specs: Vec::new(),
            values: HashMap::new(),
        }
    }

    pub fn string(
        &mut self,
        name: &'static str,
        default: &'static str,
        usage: &'static str,
    ) -> &mut Self {
        self.specs.push(Spec {
            name,
            kind: Kind::Str(default),
            usage,
        });
        self
    }

    pub fn boolean(&mut self, name: &'static str, default: bool, usage: &'static str) -> &mut Self {
        self.specs.push(Spec {
            name,
            kind: Kind::Bool(default),
            usage,
        });
        self
    }

    fn find(&self, name: &str) -> Option<&Spec> {
        self.specs.iter().find(|s| s.name == name)
    }

    /// Parses `args`. Every argument must be a registered flag; there are
    /// no positional arguments, so anything else is an error.
    pub fn parse(&mut self, args: &[String]) -> ParseOutcome {
        let mut i = 0;
        while i < args.len() {
            let arg = &args[i];
            let Some(rest) = arg.strip_prefix('-') else {
                return ParseOutcome::Error(format!("unexpected argument {arg:?}"));
            };
            let rest = rest.strip_prefix('-').unwrap_or(rest);
            if rest == "h" || rest == "help" {
                return ParseOutcome::HelpRequested;
            }
            let (name, inline_value) = match rest.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (rest, None),
            };
            let Some(spec) = self.find(name) else {
                return ParseOutcome::Error(format!("flag provided but not defined: --{name}"));
            };
            match spec.kind {
                Kind::Bool(_) => {
                    let value = inline_value.unwrap_or_else(|| "true".to_string());
                    self.values.insert(name.to_string(), value);
                }
                Kind::Str(_) => {
                    let value = match inline_value {
                        Some(v) => v,
                        None => {
                            i += 1;
                            match args.get(i) {
                                Some(v) => v.clone(),
                                None => {
                                    return ParseOutcome::Error(format!(
                                        "flag --{name} requires a value"
                                    ))
                                }
                            }
                        }
                    };
                    self.values.insert(name.to_string(), value);
                }
            }
            i += 1;
        }
        ParseOutcome::Ok
    }

    pub fn get_str(&self, name: &str) -> String {
        if let Some(v) = self.values.get(name) {
            return v.clone();
        }
        match self.find(name).map(|s| &s.kind) {
            Some(Kind::Str(default)) => default.to_string(),
            _ => panic!("get_str({name:?}): not a registered string flag"),
        }
    }

    pub fn get_bool(&self, name: &str) -> bool {
        if let Some(v) = self.values.get(name) {
            return v == "true";
        }
        match self.find(name).map(|s| &s.kind) {
            Some(Kind::Bool(default)) => *default,
            _ => panic!("get_bool({name:?}): not a registered boolean flag"),
        }
    }

    pub fn print_usage(&self) {
        eprintln!("Usage: {} [flags]", self.prog);
        eprintln!("Flags:");
        for s in &self.specs {
            let default = match s.kind {
                Kind::Str(d) => format!("{d:?}"),
                Kind::Bool(d) => d.to_string(),
            };
            eprintln!("  --{:<24} {} (default {})", s.name, s.usage, default);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(strs: &[&str]) -> Vec<String> {
        strs.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn parses_string_flags_space_and_equals_form() {
        let mut fs = FlagSet::new("prog");
        fs.string("a", "default-a", "");
        fs.string("b", "default-b", "");
        assert!(matches!(
            fs.parse(&args(&["--a", "1", "--b=2"])),
            ParseOutcome::Ok
        ));
        assert_eq!(fs.get_str("a"), "1");
        assert_eq!(fs.get_str("b"), "2");
    }

    #[test]
    fn missing_flags_use_defaults() {
        let mut fs = FlagSet::new("prog");
        fs.string("a", "default-a", "");
        fs.boolean("f", false, "");
        assert!(matches!(fs.parse(&args(&[])), ParseOutcome::Ok));
        assert_eq!(fs.get_str("a"), "default-a");
        assert!(!fs.get_bool("f"));
    }

    #[test]
    fn bare_bool_flag_means_true() {
        let mut fs = FlagSet::new("prog");
        fs.boolean("force", false, "");
        assert!(matches!(fs.parse(&args(&["--force"])), ParseOutcome::Ok));
        assert!(fs.get_bool("force"));
    }

    #[test]
    fn rejects_unknown_flag() {
        let mut fs = FlagSet::new("prog");
        fs.string("a", "x", "");
        assert!(matches!(
            fs.parse(&args(&["--nope", "1"])),
            ParseOutcome::Error(_)
        ));
    }

    #[test]
    fn rejects_missing_value_for_string_flag() {
        let mut fs = FlagSet::new("prog");
        fs.string("a", "x", "");
        assert!(matches!(fs.parse(&args(&["--a"])), ParseOutcome::Error(_)));
    }

    #[test]
    fn help_flag_short_circuits() {
        let mut fs = FlagSet::new("prog");
        fs.string("a", "x", "");
        assert!(matches!(
            fs.parse(&args(&["-h"])),
            ParseOutcome::HelpRequested
        ));
        assert!(matches!(
            fs.parse(&args(&["--help"])),
            ParseOutcome::HelpRequested
        ));
    }
}
