//! Finite Options evaluation for the explicit no-follow static tree contract.
const INDEXES: u8 = 1;
const INCLUDES: u8 = 2;
const LINKS: u8 = 4;
const OWNER: u8 = 8;
const CGI: u8 = 16;
const MULTI: u8 = 32;

#[derive(Clone, Copy)]
pub(super) struct State {
    bits: u8,
    add: u8,
    remove: u8,
}

impl Default for State {
    fn default() -> Self {
        Self {
            bits: LINKS,
            add: 0,
            remove: 0,
        }
    }
}

fn feature(value: &str) -> Option<u8> {
    match value.to_ascii_lowercase().as_str() {
        "indexes" => Some(INDEXES),
        "includes" | "includesnoexec" => Some(INCLUDES),
        "followsymlinks" => Some(LINKS),
        "symlinksifownermatch" => Some(OWNER),
        "execcgi" => Some(CGI),
        "multiviews" => Some(MULTI),
        "none" => Some(0),
        "all" => Some(INDEXES | INCLUDES | LINKS | CGI),
        _ => None,
    }
}

impl State {
    pub(super) fn merge(&mut self, values: &[String]) -> Result<(), ()> {
        let first = values.first().ok_or(())?;
        if values.len() > 16 {
            return Err(());
        }
        let relative = first.starts_with(['+', '-']);
        let special = first.eq_ignore_ascii_case("none") || first.eq_ignore_ascii_case("all");
        let (mut bits, mut add, mut remove) = (0, 0, 0);
        for (index, value) in values.iter().enumerate() {
            let signed = value.starts_with(['+', '-']);
            if index > 0 && (special && !signed || !special && signed != relative) {
                return Err(());
            }
            let word = value.strip_prefix(['+', '-']).unwrap_or(value);
            if (word.eq_ignore_ascii_case("none") || word.eq_ignore_ascii_case("all"))
                && (signed || index != 0)
            {
                return Err(());
            }
            let flag = feature(word).ok_or(())?;
            if value.starts_with('-') {
                remove |= flag;
                add &= !flag;
                bits &= !flag;
            } else if value.starts_with('+') {
                add |= flag;
                remove &= !flag;
                bits |= flag;
            } else {
                bits |= flag;
            }
        }
        if relative {
            self.add = (self.add & !remove) | add;
            self.remove = (self.remove & !add) | remove;
            self.bits = (self.bits & !self.remove) | self.add;
        } else {
            self.bits = bits;
            self.add = add;
            self.remove = remove;
        }
        Ok(())
    }

    pub(super) fn safe(self) -> bool {
        self.bits & (INDEXES | INCLUDES | CGI | MULTI) == 0
    }

    pub(super) fn safe_without_exec(self) -> bool {
        self.bits & (INCLUDES | CGI) == 0
    }

    pub(super) fn permits_rewrite(self) -> bool {
        self.bits & (LINKS | OWNER) != 0
    }
}

pub(super) fn valid(values: &[String]) -> bool {
    State::default().merge(values).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn apply(state: &mut State, text: &str) -> Result<(), ()> {
        state.merge(
            &text
                .split_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>(),
        )
    }
    #[test]
    fn finite_options_preserve_absolute_resets_relative_inheritance_and_safe_defaults() {
        for layers in [
            vec![],
            vec!["-Indexes"],
            vec!["None +FollowSymLinks"],
            vec!["All -Indexes -Includes -ExecCGI"],
            vec!["Indexes IncludesNoExec MultiViews", "None"],
            vec!["+Indexes", "-Indexes +FollowSymLinks"],
            vec!["SymLinksIfOwnerMatch"],
        ] {
            let mut state = State::default();
            for layer in layers {
                assert!(apply(&mut state, layer).is_ok());
            }
            assert!(state.safe());
        }
        for layer in [
            "Indexes",
            "IncludesNoExec",
            "Includes",
            "ExecCGI",
            "MultiViews",
            "All",
            "+Indexes",
        ] {
            let mut state = State::default();
            assert!(apply(&mut state, layer).is_ok());
            assert!(!state.safe());
        }
        let mut state = State::default();
        for layer in ["+Indexes", "None", "+FollowSymLinks"] {
            assert!(apply(&mut state, layer).is_ok());
        }
        assert!(
            state.safe(),
            "an absolute reset must discard inherited relative additions"
        );
    }
    #[test]
    fn finite_options_reject_unknown_flags_and_ambiguous_mixed_syntax() {
        for layer in [
            "",
            "+All",
            "-None",
            "Indexes +FollowSymLinks",
            "+Indexes FollowSymLinks",
            "None FollowSymLinks",
            "FollowSymLinks None",
            "All All",
            "+Unknown",
            "RunScripts",
        ] {
            assert!(apply(&mut State::default(), layer).is_err(), "{layer}");
        }
    }
}
