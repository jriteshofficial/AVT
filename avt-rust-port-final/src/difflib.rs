//! difflib.unified_diff, ported so that recorded file changes read exactly like the Python version's.
use std::collections::HashMap;

struct Matcher<'a> {
    a: &'a [&'a str],
    b2j: HashMap<&'a str, Vec<usize>>,
    b: &'a [&'a str],
}
type Op = (u8, usize, usize, usize, usize);

impl<'a> Matcher<'a> {
    fn new(a: &'a [&'a str], b: &'a [&'a str]) -> Matcher<'a> {
        let mut b2j: HashMap<&str, Vec<usize>> = HashMap::new();
        for (i, l) in b.iter().enumerate() {
            b2j.entry(l).or_default().push(i);
        }
        if b.len() >= 200 {
            let top = b.len() / 100 + 1; // lines this common do not start a match
            b2j.retain(|_, v| v.len() <= top);
        }
        Matcher { a, b2j, b }
    }
    fn longest(&self, alo: usize, ahi: usize, blo: usize, bhi: usize) -> (usize, usize, usize) {
        let (mut bi, mut bj, mut size) = (alo, blo, 0);
        let mut len: HashMap<usize, usize> = HashMap::new();
        for i in alo..ahi {
            let mut new = HashMap::new();
            for &j in self.b2j.get(self.a[i]).into_iter().flatten() {
                if j < blo {
                    continue;
                }
                if j >= bhi {
                    break;
                }
                let k = if j == 0 { 1 } else { len.get(&(j - 1)).copied().unwrap_or(0) + 1 };
                new.insert(j, k);
                if k > size {
                    (bi, bj, size) = (i + 1 - k, j + 1 - k, k);
                }
            }
            len = new;
        }
        while bi > alo && bj > blo && self.a[bi - 1] == self.b[bj - 1] {
            (bi, bj, size) = (bi - 1, bj - 1, size + 1);
        }
        while bi + size < ahi && bj + size < bhi && self.a[bi + size] == self.b[bj + size] {
            size += 1;
        }
        (bi, bj, size)
    }
    fn blocks(&self) -> Vec<(usize, usize, usize)> {
        let (la, lb) = (self.a.len(), self.b.len());
        let (mut todo, mut found) = (vec![(0, la, 0, lb)], vec![]);
        while let Some((alo, ahi, blo, bhi)) = todo.pop() {
            let (i, j, k) = self.longest(alo, ahi, blo, bhi);
            if k > 0 {
                found.push((i, j, k));
                if alo < i && blo < j {
                    todo.push((alo, i, blo, j));
                }
                if i + k < ahi && j + k < bhi {
                    todo.push((i + k, ahi, j + k, bhi));
                }
            }
        }
        found.sort();
        let mut out: Vec<(usize, usize, usize)> = vec![];
        for (i, j, k) in found {
            match out.last_mut() {
                Some(l) if l.0 + l.2 == i && l.1 + l.2 == j => l.2 += k,
                _ => out.push((i, j, k)),
            }
        }
        out.push((la, lb, 0));
        out
    }
    /// How many elements the two sides have in common, in order
    fn matched(&self) -> usize {
        self.blocks().iter().map(|b| b.2).sum()
    }
    fn opcodes(&self) -> Vec<Op> {
        let (mut i, mut j, mut out) = (0, 0, vec![]);
        for (ai, bj, k) in self.blocks() {
            match (i < ai, j < bj) {
                (true, true) => out.push((b'r', i, ai, j, bj)),
                (true, false) => out.push((b'd', i, ai, j, bj)),
                (false, true) => out.push((b'i', i, ai, j, bj)),
                _ => {}
            }
            (i, j) = (ai + k, bj + k);
            if k > 0 {
                out.push((b'e', ai, i, bj, j));
            }
        }
        out
    }
    fn grouped(&self, n: usize) -> Vec<Vec<Op>> {
        let mut codes = self.opcodes();
        if codes.is_empty() {
            codes.push((b'e', 0, 1, 0, 1));
        }
        if let Some(c) = codes.first_mut().filter(|c| c.0 == b'e') {
            (c.1, c.3) = (c.1.max(c.2.saturating_sub(n)), c.3.max(c.4.saturating_sub(n)));
        }
        if let Some(c) = codes.last_mut().filter(|c| c.0 == b'e') {
            (c.2, c.4) = (c.2.min(c.1 + n), c.4.min(c.3 + n));
        }
        let (mut out, mut group) = (vec![], vec![]);
        for (t, mut i1, i2, mut j1, j2) in codes {
            if t == b'e' && i2 - i1 > 2 * n {
                group.push((t, i1, i2.min(i1 + n), j1, j2.min(j1 + n)));
                out.push(std::mem::take(&mut group));
                (i1, j1) = (i1.max(i2.saturating_sub(n)), j1.max(j2.saturating_sub(n)));
            }
            group.push((t, i1, i2, j1, j2));
        }
        if !group.is_empty() && !(group.len() == 1 && group[0].0 == b'e') {
            out.push(group);
        }
        out
    }
}
fn range(start: usize, stop: usize) -> String {
    match stop - start {
        1 => (start + 1).to_string(),
        0 => format!("{start},0"),
        n => format!("{},{n}", start + 1),
    }
}
/// list(difflib.unified_diff(a, b, "before", "after", lineterm="", n=n))
pub fn unified_diff(a: &[&str], b: &[&str], n: usize) -> Vec<String> {
    let mut out = vec![];
    for g in Matcher::new(a, b).grouped(n) {
        if out.is_empty() {
            out.extend(["--- before".to_string(), "+++ after".to_string()]);
        }
        let (f, l) = (g[0], g[g.len() - 1]);
        out.push(format!("@@ -{} +{} @@", range(f.1, l.2), range(f.3, l.4)));
        for (t, i1, i2, j1, j2) in g {
            if t == b'e' {
                out.extend(a[i1..i2].iter().map(|l| format!(" {l}")));
                continue;
            }
            if t != b'i' {
                out.extend(a[i1..i2].iter().map(|l| format!("-{l}")));
            }
            if t != b'd' {
                out.extend(b[j1..j2].iter().map(|l| format!("+{l}")));
            }
        }
    }
    out
}

/// difflib.get_close_matches(word, options, 1, cutoff): the option most like word, or None
pub fn close_match(word: &str, options: &[String], cutoff: f64) -> Option<String> {
    let chars = |s: &str| s.chars().map(|c| c.to_string()).collect::<Vec<_>>();
    let w = chars(word);
    let w: Vec<&str> = w.iter().map(|s| s.as_str()).collect();
    let mut best: Option<(f64, &String)> = None;
    for o in options {
        let c = chars(o);
        let c: Vec<&str> = c.iter().map(|s| s.as_str()).collect();
        let total = w.len() + c.len();
        let ratio = if total == 0 { 1.0 } else { 2.0 * Matcher::new(&c, &w).matched() as f64 / total as f64 };
        // the best score wins; between equal scores the later text, as heapq.nlargest on (score, text) does
        if ratio >= cutoff && best.is_none_or(|(r, b)| (ratio, o) > (r, b)) {
            best = Some((ratio, o));
        }
    }
    best.map(|b| b.1.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn like_python() {
        let (a, b): (Vec<&str>, Vec<&str>) = ("one two three four five six seven eight".split(' ').collect(), "one two 3 four five six seven eight nine".split(' ').collect());
        assert_eq!(unified_diff(&a, &b, 2).join("\n"), "--- before\n+++ after\n@@ -1,5 +1,5 @@\n one\n two\n-three\n+3\n four\n five\n@@ -7,2 +7,3 @@\n seven\n eight\n+nine");
        assert!(unified_diff(&a, &a, 2).is_empty());
        assert_eq!(unified_diff(&[], &["x"], 2).join("|"), "--- before|+++ after|@@ -0,0 +1 @@|+x");
    }
}
