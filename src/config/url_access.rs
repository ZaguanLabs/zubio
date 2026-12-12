//! Bounded URL authorization independent of handler selection.

#[derive(Debug)]
pub struct UrlAccess {
    pub prefix: String,
    pub require: UrlRequirement,
    pub match_kind: UrlMatch,
    pub case_insensitive: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum UrlRequirement {
    Local,
    AllDenied,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum UrlMatch {
    #[default]
    Prefix,
    Literal,
    Exact,
    HiddenSegments,
}

impl UrlAccess {
    pub(super) fn valid(&self) -> bool {
        self.prefix.len() <= 1024
            && super::valid_redirect_prefix(&self.prefix)
            && (self.require != UrlRequirement::Local
                || self.match_kind == UrlMatch::Prefix && !self.case_insensitive)
            && (self.match_kind != UrlMatch::HiddenSegments
                || self.prefix == "/" && !self.case_insensitive)
    }
}
