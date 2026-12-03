//! Minimal XML output and input helpers for the S3 wire format.

use quick_xml::{Reader, events::Event};

pub const NAMESPACE: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

pub fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\r' => out.push_str("&#13;"),
            other => out.push(other),
        }
    }
    out
}

pub struct Writer(String);

impl Writer {
    pub fn new(root: &str) -> Self {
        Self(format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<{root} xmlns=\"{NAMESPACE}\">"
        ))
    }
    pub fn bare(root: &str) -> Self {
        Self(format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<{root}>"
        ))
    }
    pub fn field(&mut self, name: &str, value: impl std::fmt::Display) -> &mut Self {
        self.0
            .push_str(&format!("<{name}>{}</{name}>", escape(&value.to_string())));
        self
    }
    pub fn open(&mut self, name: &str) -> &mut Self {
        self.0.push_str(&format!("<{name}>"));
        self
    }
    pub fn close(&mut self, name: &str) -> &mut Self {
        self.0.push_str(&format!("</{name}>"));
        self
    }
    pub fn finish(mut self, root: &str) -> String {
        self.0.push_str(&format!("</{root}>"));
        self.0
    }
}

/// Collect `(path, text)` pairs for every text node, where path joins local element names with `/`.
pub fn texts(input: &[u8]) -> Result<Vec<(String, String)>, ()> {
    let mut reader = Reader::from_reader(input);
    reader.config_mut().trim_text(true);
    let mut stack: Vec<String> = Vec::new();
    let mut out = Vec::new();
    let mut buffer = Vec::new();
    loop {
        match reader.read_event_into(&mut buffer).map_err(|_| ())? {
            Event::Start(element) => {
                stack.push(String::from_utf8_lossy(element.local_name().as_ref()).into_owned());
                out.push((stack.join("/"), String::new()));
            }
            Event::End(_) => {
                stack.pop();
            }
            Event::Empty(element) => {
                let mut path = stack.join("/");
                if !path.is_empty() {
                    path.push('/');
                }
                path.push_str(&String::from_utf8_lossy(element.local_name().as_ref()));
                out.push((path, String::new()));
            }
            Event::Text(text) => {
                let value = text.unescape().map_err(|_| ())?.into_owned();
                if let Some(last) = out.last_mut()
                    && last.0 == stack.join("/")
                {
                    last.1.push_str(&value);
                }
            }
            Event::CData(data) => {
                let value = String::from_utf8_lossy(&data).into_owned();
                if let Some(last) = out.last_mut() {
                    last.1.push_str(&value);
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buffer.clear();
    }
    if !stack.is_empty() {
        return Err(());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_nested_text_with_entities() {
        let input = br#"<CompleteMultipartUpload xmlns="x"><Part><PartNumber>1</PartNumber><ETag>&quot;abc&quot;</ETag></Part><Part><PartNumber>2</PartNumber><ETag>"def"</ETag></Part></CompleteMultipartUpload>"#;
        let items = texts(input).unwrap();
        let etags: Vec<_> = items
            .iter()
            .filter(|(path, _)| path == "CompleteMultipartUpload/Part/ETag")
            .map(|(_, value)| value.as_str())
            .collect();
        assert_eq!(etags, ["\"abc\"", "\"def\""]);
        assert!(texts(b"<a><b></a>").is_err());
    }
}
