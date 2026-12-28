//! The small PDF writer of avt_nx54.py: standard fonts, text, boxes and lines, enough for an incident report.
use crate::py::*;
use std::io::Write;
use std::sync::LazyLock;

static T: LazyLock<Value> = LazyLock::new(|| loads(include_str!("../data/nx54.json")).unwrap());
static HELV: LazyLock<Vec<i64>> = LazyLock::new(|| T.arr("HELV").iter().map(|w| w.as_i64().unwrap()).collect());
pub type Rgb = (f64, f64, f64);
pub const W: f64 = 595.28;
pub const H: f64 = 841.89;
pub const M: f64 = 48.0;
pub const DARK: Rgb = (0.1, 0.11, 0.16);
pub const GREY: Rgb = (0.42, 0.44, 0.52);
pub const ACCENT: Rgb = (0.36, 0.33, 0.95);
const FAINT: Rgb = (0.45, 0.47, 0.55);

/// Text with only the letters the standard fonts have
pub fn plain(s: &str) -> String {
    let known = T.g("ASCII");
    s.chars().map(|c| known.g(&c.to_string()).as_str().map_or_else(|| if (c as u32) < 256 { c.to_string() } else { "?".into() }, String::from)).collect()
}
fn width(s: &[char], size: f64, bold: bool) -> f64 {
    let n: i64 = s.iter().map(|c| if (' '..'\x7f').contains(c) { HELV[*c as usize - 32] } else { 556 }).sum();
    n as f64 * size / 1000.0 * if bold { 1.07 } else { 1.0 }
}
fn escape(s: &str) -> String {
    plain(s).replace('\\', "\\\\").replace('(', "\\(").replace(')', "\\)")
}
pub fn wrap(s: &str, size: f64, room: f64, bold: bool) -> Vec<String> {
    let mut out = vec![];
    for para in plain(s).split('\n') {
        let mut line = String::new();
        for word in para.split(' ') {
            let mut word: Vec<char> = word.chars().collect();
            while width(&word, size, bold) > room {
                let mut n = word.len(); // very long words (hashes, URLs) are cut
                while n > 1 && width(&word[..n], size, bold) > room {
                    n -= 1;
                }
                if !line.is_empty() {
                    out.push(std::mem::take(&mut line));
                }
                out.push(word.drain(..n).collect());
            }
            let word: String = word.into_iter().collect();
            let t = format!("{line} {word}").trim().to_string();
            if width(&t.chars().collect::<Vec<_>>(), size, bold) <= room {
                line = t;
            } else {
                out.push(std::mem::replace(&mut line, word));
            }
        }
        out.push(line);
    }
    out
}
pub struct Pdf {
    pages: Vec<Vec<String>>,
    ops: Vec<String>,
    pub y: f64,
    title: String,
    footer: String,
}
impl Pdf {
    pub fn new(title: String, footer: String) -> Pdf {
        Pdf { pages: vec![], ops: vec![], y: H - M, title, footer }
    }
    /// Start a new page when less than h is left on this one.
    pub fn need(&mut self, h: f64) {
        if self.y - h < M + 24.0 {
            self.pages.push(std::mem::take(&mut self.ops));
            let t = cut(&plain(&self.title), 90).to_string();
            self.text(M, H - 30.0, &t, 8.0, "F1", FAINT);
            self.y = H - M - 6.0;
        }
    }
    pub fn rect(&mut self, x: f64, y: f64, w: f64, h: f64, c: Rgb) {
        self.ops.push(format!("{:.3} {:.3} {:.3} rg {x:.2} {y:.2} {w:.2} {h:.2} re f", c.0, c.1, c.2));
    }
    pub fn text(&mut self, x: f64, y: f64, s: &str, size: f64, font: &str, c: Rgb) {
        self.ops.push(format!("BT {:.3} {:.3} {:.3} rg /{font} {size} Tf {x:.2} {y:.2} Td ({}) Tj ET", c.0, c.1, c.2, escape(s)));
    }
    pub fn para(&mut self, s: &str, size: f64, font: &str, c: Rgb) {
        for l in wrap(s, size, W - 2.0 * M, font == "F2") {
            self.need(size * 1.38);
            self.y -= size * 1.38;
            self.text(M, self.y, &l, size, font, c);
        }
        self.y -= 4.0;
    }
    pub fn h2(&mut self, s: &str) {
        self.need(44.0);
        self.y -= 24.0;
        self.rect(M, self.y - 4.0, 3.0, 16.0, ACCENT);
        self.text(M + 10.0, self.y, s, 13.0, "F2", DARK);
        self.y -= 10.0;
    }
    pub fn rows(&mut self, pairs: &[(&str, String)]) {
        let key = 130.0;
        for (k, v) in pairs {
            let lines = wrap(v, 10.0, W - 2.0 * M - key, false);
            self.need(14.0 * lines.len() as f64 + 4.0);
            self.y -= 14.0;
            self.text(M, self.y, k, 9.5, "F1", GREY);
            for (j, l) in lines.iter().enumerate() {
                if j > 0 {
                    self.y -= 13.0;
                }
                self.text(M + key, self.y, l, 10.0, if j == 0 && matches!(*k, "Severity" | "Status") { "F2" } else { "F1" }, DARK);
            }
            self.y -= 4.0;
            self.ops.push(format!("0.850 0.860 0.900 RG 0.6 w {M:.2} {:.2} m {:.2} {:.2} l S", self.y, W - M, self.y));
        }
    }
    pub fn bullets(&mut self, items: &[String], size: f64, mono: bool) {
        for i in items {
            for (j, l) in wrap(i, size, W - 2.0 * M - 14.0, false).iter().enumerate() {
                self.need(size * 1.4);
                self.y -= size * 1.4;
                if j == 0 {
                    self.text(M + 2.0, self.y, "-", size, "F1", ACCENT);
                }
                self.text(M + 14.0, self.y, l, size, if mono { "F3" } else { "F1" }, DARK);
            }
            self.y -= 2.0;
        }
    }
    pub fn build(mut self) -> R<Vec<u8>> {
        self.pages.push(std::mem::take(&mut self.ops));
        let n = self.pages.len();
        let font = |name: &str| format!("<< /Type /Font /Subtype /Type1 /BaseFont /{name} /Encoding /WinAnsiEncoding >>").into_bytes();
        // 1 catalog, 2 pages, 3-5 fonts, then page and content pairs, then info
        let kids: Vec<String> = (0..n).map(|k| format!("{} 0 R", 6 + 2 * k)).collect();
        let mut objs = vec![b"<< /Type /Catalog /Pages 2 0 R >>".to_vec(), format!("<< /Type /Pages /Kids [{}] /Count {n} >>", kids.join(" ")).into_bytes(), font("Helvetica"), font("Helvetica-Bold"), font("Courier")];
        for (k, ops) in self.pages.iter().enumerate() {
            let foot = [format!("BT 0.45 0.47 0.55 rg /F1 8 Tf {M:.2} 26 Td ({}) Tj ET", escape(&self.footer)), format!("BT 0.45 0.47 0.55 rg /F1 8 Tf {:.2} 26 Td (Page {} of {n}) Tj ET", W - M - 40.0, k + 1)];
            let text = ops.iter().chain(&foot).map(|s| s.as_str()).collect::<Vec<_>>().join("\n");
            let mut z = flate2::write::ZlibEncoder::new(vec![], flate2::Compression::default());
            z.write_all(&text.chars().map(|c| c as u8).collect::<Vec<u8>>())?;
            let data = z.finish()?;
            objs.push(format!("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {W} {H}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {} 0 R >>", 7 + 2 * k).into_bytes());
            objs.push([format!("<< /Length {} /Filter /FlateDecode >>\nstream\n", data.len()).as_bytes(), &data, b"\nendstream"].concat());
        }
        objs.push(format!("<< /Title ({}) /Producer (AVT) /Creator (AVT incident report) /CreationDate (D:{}) >>", escape(&self.title), strftime("%Y%m%d%H%M%S", now())).into_bytes());
        let (mut out, mut at) = (b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n".to_vec(), String::new());
        for (k, o) in objs.iter().enumerate() {
            at += &format!("{:010} 00000 n \n", out.len());
            out.extend(format!("{} 0 obj\n", k + 1).bytes());
            out.extend(o);
            out.extend(b"\nendobj\n");
        }
        let (xref, n) = (out.len(), objs.len());
        out.extend(format!("xref\n0 {}\n0000000000 65535 f \n{at}trailer\n<< /Size {} /Root 1 0 R /Info {n} 0 R >>\nstartxref\n{xref}\n%%EOF\n", n + 1, n + 1).bytes());
        Ok(out)
    }
}
