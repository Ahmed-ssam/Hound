/// New time-sortable identifier (ULID, 26 chars, Crockford base32).
pub fn new_id() -> String {
    ulid::Ulid::new().to_string()
}

/// True if `s` is a syntactically valid ULID. Used to validate ids from the UI.
pub fn is_valid_id(s: &str) -> bool {
    s.len() == 26 && ulid::Ulid::from_string(s).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_valid_and_unique() {
        let a = new_id();
        let b = new_id();
        assert!(is_valid_id(&a));
        assert_ne!(a, b);
    }

    #[test]
    fn rejects_garbage() {
        assert!(!is_valid_id(""));
        assert!(!is_valid_id("../../etc/passwd"));
        assert!(!is_valid_id("01ARZ3NDEKTSV4RRFFQ69G5FA!"));
    }
}
