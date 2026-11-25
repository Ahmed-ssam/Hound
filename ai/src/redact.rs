//! Redaction of secrets and personal data before anything reaches a provider.
//!
//! `RedactedText` can only be created by [`redact`], so un-redacted text cannot
//! be passed to a provider by mistake — the type system enforces it. The rules
//! themselves live in `hound-redact`, shared with evidence and reports.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedText {
    text: String,
    count: u32,
}

impl RedactedText {
    pub fn as_str(&self) -> &str {
        &self.text
    }
    pub fn redactions(&self) -> u32 {
        self.count
    }
}

pub fn redact(input: &str) -> RedactedText {
    let s = hound_redact::scrub(input);
    RedactedText {
        text: s.text,
        count: s.count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_text_is_scrubbed() {
        let r = redact("Authorization: Bearer abcdefghijklmnop12345 and api_key=s3cr3tvalue99");
        assert!(
            !r.as_str().contains("abcdefghijklmnop12345") && !r.as_str().contains("s3cr3tvalue99")
        );
        assert_eq!(r.redactions(), 2);
    }
}
