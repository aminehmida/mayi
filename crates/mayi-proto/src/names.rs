//! The name a mistyped one was probably meant to be, for messages such as
//! "no secret named GH_TOKN (did you mean GH_TOKEN?)".

/// The name in `names` that `wanted` is most likely a typo of: the same name
/// in another letter case, or one at most a third of its letters away. The
/// first of equally close names wins.
pub fn closest<'a>(wanted: &str, names: impl IntoIterator<Item = &'a str>) -> Option<&'a str> {
    let wanted: Vec<char> = wanted.to_lowercase().chars().collect();
    let limit = wanted.len() / 3;
    let mut best: Option<(usize, &str)> = None;
    for name in names {
        let d = distance(&wanted, &name.to_lowercase().chars().collect::<Vec<_>>());
        if d <= limit && best.is_none_or(|(closest, _)| d < closest) {
            best = Some((d, name));
        }
    }
    best.map(|(_, name)| name)
}

/// Edits (insertions, deletions, substitutions) from `a` to `b`.
fn distance(a: &[char], b: &[char]) -> usize {
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut current = vec![i + 1; b.len() + 1];
        for (j, cb) in b.iter().enumerate() {
            current[j + 1] = (previous[j] + usize::from(ca != cb)).min(previous[j + 1] + 1).min(current[j] + 1);
        }
        previous = current;
    }
    previous[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_near_name_is_suggested_and_a_far_one_is_not() {
        let names = ["GH_TOKEN", "NPM_TOKEN", "prod_db", "L1"];
        assert_eq!(closest("GH_TOKN", names), Some("GH_TOKEN"));
        assert_eq!(closest("gh_token", names), Some("GH_TOKEN"), "letter case aside");
        assert_eq!(closest("NPM_TOKEN_2", names), Some("NPM_TOKEN"));
        assert_eq!(closest("PROD-DB", names), Some("prod_db"));
        assert_eq!(closest("l1", names), Some("L1"));
        assert_eq!(closest("NOPE", names), None);
        assert_eq!(closest("L2", names), None, "too short to guess from");
        assert_eq!(closest("GH", names), None);
        assert_eq!(closest("anything", []), None);
    }
}
