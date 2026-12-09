//! Globs for paths represented with forward slashes on either platform.

pub(super) struct Excludes(Vec<Pattern>);

struct Pattern {
    component_only: bool,
    tokens: Vec<Token>,
}

#[derive(Clone, Copy)]
enum Token {
    Literal(char),
    Any,
    Star,
    GlobStar,
    GlobStarSlash,
}

impl Excludes {
    pub(super) fn new(patterns: &[String]) -> Self {
        Self(
            patterns
                .iter()
                .map(|pattern| Pattern::new(pattern))
                .collect(),
        )
    }

    pub(super) fn matches(&self, path: &str) -> bool {
        self.0.iter().any(|pattern| {
            if pattern.component_only {
                path.split('/').any(|component| pattern.matches(component))
            } else {
                pattern.matches(path)
            }
        })
    }
}

impl Pattern {
    fn new(pattern: &str) -> Self {
        let mut chars = pattern.chars().peekable();
        let mut tokens = Vec::new();
        while let Some(ch) = chars.next() {
            tokens.push(match ch {
                '?' => Token::Any,
                '*' if chars.next_if_eq(&'*').is_some() => {
                    while chars.next_if_eq(&'*').is_some() {}
                    if (tokens.is_empty()
                        || matches!(
                            tokens.last(),
                            Some(Token::Literal('/') | Token::GlobStarSlash)
                        ))
                        && chars.next_if_eq(&'/').is_some()
                    {
                        Token::GlobStarSlash
                    } else {
                        Token::GlobStar
                    }
                }
                '*' => Token::Star,
                literal => Token::Literal(literal),
            });
        }
        Self {
            component_only: !pattern.contains('/'),
            tokens,
        }
    }

    fn matches(&self, path: &str) -> bool {
        let path: Vec<char> = path.chars().collect();
        let mut suffix = vec![false; path.len() + 1];
        let mut matched = suffix.clone();
        suffix[path.len()] = true;
        for &token in self.tokens.iter().rev() {
            matched[path.len()] =
                matches!(token, Token::Star | Token::GlobStar | Token::GlobStarSlash)
                    && suffix[path.len()];
            let mut after_slash = false;
            for index in (0..path.len()).rev() {
                let ch = path[index];
                if ch == '/' {
                    after_slash |= suffix[index + 1];
                }
                matched[index] = match token {
                    Token::Literal(literal) => ch == literal && suffix[index + 1],
                    Token::Any => ch != '/' && suffix[index + 1],
                    Token::Star => suffix[index] || (ch != '/' && matched[index + 1]),
                    Token::GlobStar => suffix[index] || matched[index + 1],
                    Token::GlobStarSlash => suffix[index] || after_slash,
                };
            }
            std::mem::swap(&mut suffix, &mut matched);
        }
        suffix[0]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn component_patterns_match_at_any_depth() {
        let excludes = Excludes::new(&[
            ".git".into(),
            "node_modules".into(),
            "*.log".into(),
            "?.tmp".into(),
        ]);
        for path in [
            "a/.git/config",
            "node_modules/a",
            "a/b/build.log",
            "a/猫.tmp",
        ] {
            assert!(excludes.matches(path), "{path}");
        }
        for path in [
            "a/.github/config",
            "a/node_modules2",
            "a/log.txt",
            "a/two.tmp",
        ] {
            assert!(!excludes.matches(path), "{path}");
        }
    }

    #[test]
    fn globstar_spans_segments_and_segment_wildcards_do_not() {
        assert!(Pattern::new("src/**/x?.rs").matches("src/x1.rs"));
        assert!(Pattern::new("src/**/x?.rs").matches("src/a/b/x2.rs"));
        assert!(Pattern::new("src/**/**/x?.rs").matches("src/x1.rs"));
        assert!(Pattern::new("**/**/x?.rs").matches("x1.rs"));
        assert!(!Pattern::new("src/*/x?.rs").matches("src/a/b/x2.rs"));
        assert!(!Pattern::new("src/?.rs").matches("src/.rs"));
        assert!(Pattern::new("src/**.rs").matches("src/a/b/read.rs"));
        assert!(!Pattern::new("**/foo").matches("notfoo"));
    }
}
