//! HTTP/2 request and outgoing field validation.
//!
//! This crate owns its field and URI checks. RFC 9113 section 8.3.1
//! requires scheme-based Host/:authority normalization for intermediaries;
//! this intentionally differs from HTTP/3's exact field comparison.
use crate::hpack::{self, Field, FieldSection, Fields};

mod validate;
pub(crate) use validate::{Validated, Validator, normalized_authority};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestError {
    Malformed(&'static str),
    ExpectationFailed,
}

fn is_tchar_lower(b: u8) -> bool {
    b.is_ascii_lowercase()
        || b.is_ascii_digit()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// A request head with field syntax and request pseudo-fields checked.
///
/// Content-Length syntax and duplicate lines are checked here; the caller
/// validates origin policy and aggregate body length. [`Self::field`]
/// returns only the first occurrence; use [`Self::fields`] for duplicates.
#[derive(Debug)]
pub struct Head {
    fields: Fields,
    method: usize,
    scheme: Option<usize>,
    authority: Option<usize>,
    path: Option<usize>,
    /// Index of the first regular (non-pseudo) field.
    regular: usize,
    content_length: Option<u64>,
    expectation: Result<bool, RequestError>,
}

/// RFC 9110 field-value: no CTLs but HTAB, no leading or trailing
/// whitespace.
pub(crate) fn valid_value(value: &[u8]) -> bool {
    let ws = |b: &u8| *b == b' ' || *b == b'\t';
    without_controls(value) && !value.first().is_some_and(ws) && !value.last().is_some_and(ws)
}

/// No control characters but HTAB.
fn without_controls(mut value: &[u8]) -> bool {
    /// Bytes checked at once: the compiler uses vector instructions for an
    /// array of this size, which it does not for a slice.
    const BLOCK: usize = 16;
    fn clean<const N: usize>(bytes: &[u8; N]) -> bool {
        let mut found = false;
        for &b in bytes {
            found |= ((b < 0x20) & (b != b'\t')) | (b == 0x7f);
        }
        !found
    }
    while let Some((block, rest)) = value.split_first_chunk::<BLOCK>() {
        if !clean(block) {
            return false;
        }
        value = rest;
    }
    value.iter().all(|&b| clean(&[b]))
}

fn unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn sub_delim(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
}

fn decimal(value: &[u8]) -> Option<u64> {
    if value.is_empty() {
        return None;
    }
    value.iter().try_fold(0u64, |number, &b| {
        if !b.is_ascii_digit() {
            return None;
        }
        number.checked_mul(10)?.checked_add(u64::from(b - b'0'))
    })
}

fn hex(b: u8) -> u8 {
    if b.is_ascii_digit() {
        b - b'0'
    } else {
        b.to_ascii_lowercase() - b'a' + 10
    }
}

fn connection_specific(name: &[u8]) -> bool {
    matches!(
        name,
        b"connection" | b"proxy-connection" | b"keep-alive" | b"transfer-encoding" | b"upgrade"
    )
}

/// HTTP/2 trailer syntax and framing checks. The adapter also applies
/// the server application's smaller MAX_TRAILER_FIELDS and trailer policy.
pub fn validate_trailers(fields: &Fields) -> Result<(), RequestError> {
    let mut validator = Validator::new(true, false);
    loop {
        let mut work = usize::MAX;
        if let Some(result) = validator.poll(fields, &mut work) {
            return result.map(|_| ());
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseKind {
    Final,
    Continue,
    Trailers,
}

/// Checks an outgoing section before HPACK size preflight, in wire order and
/// possibly in parts. Incoming upstream field bytes must pass the same checks
/// as local ones.
#[derive(Clone, Copy, Debug)]
pub struct ResponseCheck {
    kind: ResponseKind,
    count: usize,
    status: Option<u16>,
    content_length: Option<u64>,
}

impl ResponseCheck {
    pub fn new(kind: ResponseKind) -> Self {
        Self {
            kind,
            count: 0,
            status: None,
            content_length: None,
        }
    }
    /// Field lines seen so far, including `:status`.
    pub fn count(&self) -> usize {
        self.count
    }
    pub fn status(&self) -> Option<u16> {
        self.status
    }
    pub fn content_length(&self) -> Option<u64> {
        self.content_length
    }

    pub fn fields(&mut self, section: FieldSection<'_>) -> Result<(), RequestError> {
        use RequestError::Malformed;
        for field in section {
            let (name, value) = (field.name, field.value);
            if !valid_value(value) {
                return Err(Malformed("invalid response field value"));
            }
            if name.starts_with(b":") {
                self.pseudo(name, value)?;
                self.count += 1;
                continue;
            }
            if name.is_empty()
                || !name.iter().all(|&b| is_tchar_lower(b))
                || connection_specific(name)
                || name == b"te"
            {
                return Err(Malformed("invalid response field name"));
            }
            if self.kind == ResponseKind::Trailers && matches!(name, b"content-length" | b"host") {
                return Err(Malformed("forbidden response trailer"));
            }
            if name == b"content-length" {
                self.length(decimal(value).ok_or(Malformed("invalid response content-length"))?)?;
            }
            self.count += 1;
        }
        Ok(())
    }

    /// Fields checked and encoded before. Only what depends on the rest of
    /// this section is left to check.
    pub fn encoded(&mut self, fields: &EncodedFields) -> Result<(), RequestError> {
        if self.kind != ResponseKind::Final {
            return Err(RequestError::Malformed(
                "encoded fields outside a final response",
            ));
        }
        if let Some(length) = fields.content_length() {
            self.length(length)?;
        }
        self.count += fields.count();
        Ok(())
    }

    pub fn finish(&self) -> Result<(), RequestError> {
        if self.kind != ResponseKind::Trailers && self.status.is_none() {
            return Err(RequestError::Malformed("missing :status"));
        }
        Ok(())
    }

    fn pseudo(&mut self, name: &[u8], value: &[u8]) -> Result<(), RequestError> {
        use RequestError::Malformed;
        if self.kind == ResponseKind::Trailers
            || self.count != 0
            || name != b":status"
            || value.len() != 3
        {
            return Err(Malformed("invalid response pseudo-header"));
        }
        let code = decimal(value)
            .filter(|&code| (100..=599).contains(&code))
            .ok_or(Malformed("invalid response status"))? as u16;
        if (self.kind == ResponseKind::Continue && code != 100)
            || (self.kind == ResponseKind::Final && code < 200)
        {
            return Err(Malformed("invalid response status phase"));
        }
        self.status = Some(code);
        Ok(())
    }

    fn length(&mut self, length: u64) -> Result<(), RequestError> {
        use RequestError::Malformed;
        if self.content_length.is_some()
            || self.kind == ResponseKind::Continue
            || self.status == Some(204)
        {
            return Err(Malformed("forbidden or duplicate response content-length"));
        }
        if self.status == Some(205) && length != 0 {
            return Err(Malformed("205 response content-length is not zero"));
        }
        self.content_length = Some(length);
        Ok(())
    }
}

/// Regular response fields, checked and in their final wire form. The encoder
/// keeps no state between sections, so every connection may send them.
#[derive(Clone, Debug)]
pub struct EncodedFields {
    block: Vec<u8>,
    check: ResponseCheck,
}

impl Default for EncodedFields {
    fn default() -> Self {
        Self {
            block: Vec::new(),
            check: ResponseCheck::new(ResponseKind::Final),
        }
    }
}

impl EncodedFields {
    /// With memory for `bytes` of encoded fields.
    pub fn with_capacity(bytes: usize) -> Self {
        Self {
            block: Vec::with_capacity(bytes),
            ..Self::default()
        }
    }
    /// Appends one field; an error leaves the others unchanged.
    pub fn push(&mut self, field: Field<'_>) -> Result<(), RequestError> {
        use RequestError::Malformed;
        if field.name.starts_with(b":") {
            return Err(Malformed("pseudo-header among regular fields"));
        }
        let mut check = self.check;
        check.fields(&[field])?;
        hpack::encode(&[field], &mut self.block)
            .map_err(|_| Malformed("response field too large"))?;
        self.check = check;
        Ok(())
    }
    pub fn shrink_to_fit(&mut self) {
        self.block.shrink_to_fit();
    }
    pub fn block(&self) -> &[u8] {
        &self.block
    }
    pub fn count(&self) -> usize {
        self.check.count
    }
    pub fn content_length(&self) -> Option<u64> {
        self.check.content_length
    }
}

impl Head {
    /// Checks a decoded request head. `browser_targets`: see
    /// [`crate::Config::browser_targets`].
    pub fn validate(mut fields: Fields, browser_targets: bool) -> Result<Self, RequestError> {
        let mut validator = Validator::new(false, browser_targets);
        let parts = loop {
            let mut work = usize::MAX;
            if let Some(result) = validator.poll(&fields, &mut work) {
                let Validated::Head(parts) = result? else {
                    unreachable!("head validator returned trailers");
                };
                break parts;
            }
        };
        // Raw wire field count/size was checked before this transformation.
        if parts.split_cookie {
            fields.combine_cookie();
        }
        Ok(parts.finish(fields))
    }

    pub fn method(&self) -> &[u8] {
        self.fields.get(self.method).1
    }

    pub fn scheme(&self) -> Option<&[u8]> {
        self.scheme.map(|i| self.fields.get(i).1)
    }

    pub fn authority(&self) -> Option<&[u8]> {
        self.authority.map(|i| self.fields.get(i).1)
    }

    /// Request target (path and query); `None` only for CONNECT.
    pub fn path(&self) -> Option<&[u8]> {
        self.path.map(|i| self.fields.get(i).1)
    }

    /// Regular fields (no pseudo-headers), in order.
    pub fn fields(&self) -> impl Iterator<Item = (&[u8], &[u8])> + '_ {
        (self.regular..self.fields.len()).map(|i| self.fields.get(i))
    }

    /// The buffer every field lies in ([`Fields::buffer`]).
    pub fn buffer(&self) -> &[u8] {
        self.fields.buffer()
    }

    /// Regular fields and their HPACK never-indexed property. This property
    /// remains attached when an intermediary forwards or combines fields.
    pub fn fields_with_sensitive(&self) -> impl Iterator<Item = (&[u8], &[u8], bool)> + '_ {
        (self.regular..self.fields.len()).map(|i| {
            let (name, value) = self.fields.get(i);
            (name, value, self.fields.is_sensitive(i))
        })
    }

    pub fn content_length(&self) -> Option<u64> {
        self.content_length
    }

    pub fn head_only(&self) -> bool {
        self.method() == b"HEAD"
    }

    /// Every line and nonempty comma-list member participates. An unknown
    /// expectation is a 417 response decision, not a compression error.
    pub fn expects_continue(&self) -> Result<bool, RequestError> {
        self.expectation
    }

    /// First value of a regular field (names are lowercase).
    pub fn field(&self, name: &[u8]) -> Option<&[u8]> {
        self.fields().find(|(n, _)| *n == name).map(|(_, v)| v)
    }
}

#[cfg(test)]
fn validate_response(
    section: FieldSection<'_>,
    kind: ResponseKind,
) -> Result<Option<u16>, RequestError> {
    let mut check = ResponseCheck::new(kind);
    check.fields(section)?;
    check.finish()?;
    Ok(check.status())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_fields_keep_the_checks_that_depend_on_the_section() {
        let length = [
            Field::new(b"content-length", b"5"),
            Field::new(b"etag", b"\"a\""),
        ];
        let mut encoded = EncodedFields::default();
        for field in length {
            encoded.push(field).unwrap();
        }
        assert_eq!((encoded.count(), encoded.content_length()), (2, Some(5)));
        let mut wire = Vec::new();
        hpack::encode(&length, &mut wire).unwrap();
        assert_eq!(encoded.block(), wire);
        for (status, accepted) in [
            (b"200", true),
            (b"304", true),
            (b"204", false),
            (b"205", false),
        ] {
            let mut check = ResponseCheck::new(ResponseKind::Final);
            check.fields(&[Field::new(b":status", status)]).unwrap();
            assert_eq!(check.encoded(&encoded).is_ok(), accepted);
            if accepted {
                assert_eq!((check.count(), check.content_length()), (3, Some(5)));
                assert!(check.encoded(&encoded).is_err(), "duplicate length");
                assert!(check.fields(&length).is_err(), "duplicate length");
                let status = [Field::new(b":status", b"200")];
                assert!(check.fields(&status).is_err(), "late pseudo-header");
            }
        }
        for kind in [ResponseKind::Continue, ResponseKind::Trailers] {
            assert!(ResponseCheck::new(kind).encoded(&encoded).is_err());
        }
        for bad in [
            Field::new(b":status", b"200"),
            Field::new(b"connection", b"close"),
            Field::new(b"Upper", b"x"),
            Field::new(b"x", b"a\nb"),
            length[0],
        ] {
            assert!(encoded.push(bad).is_err());
        }
        assert_eq!((encoded.count(), encoded.block()), (2, &wire[..]));
    }

    use crate::hpack::Field;

    fn fields(lines: &[(&[u8], &[u8])]) -> Fields {
        Fields::try_from_iter(lines.iter().map(|&(name, value)| Field::new(name, value))).unwrap()
    }

    fn request(extra: &[(&[u8], &[u8])]) -> Result<Head, RequestError> {
        let mut lines = vec![
            (b":method".as_slice(), b"GET".as_slice()),
            (b":scheme".as_slice(), b"https".as_slice()),
            (b":path".as_slice(), b"/original%2fpath?x=1".as_slice()),
            (b":authority".as_slice(), b"Example.COM:443".as_slice()),
        ];
        lines.extend_from_slice(extra);
        Head::validate(fields(&lines), false)
    }

    #[test]
    fn host_comparison_normalizes_without_rewriting_original_authority_or_path() {
        for host in [
            b"example.com".as_slice(),
            b"%65xample.COM:",
            b"example.com:00443",
        ] {
            let head = request(&[(b"host", host)]).unwrap();
            assert_eq!(head.authority(), Some(b"Example.COM:443".as_slice()));
            assert_eq!(head.path(), Some(b"/original%2fpath?x=1".as_slice()));
        }
        assert!(request(&[(b"host", b"example.com:80")]).is_err());
        assert!(request(&[(b"host", b"elsewhere.example")]).is_err());
        assert!(request(&[(b"host", b"example.com"), (b"host", b"example.com")]).is_err());
    }

    #[test]
    fn connection_and_uri_smuggling_fields_are_rejected() {
        for (name, value) in [
            (b"X-Upper".as_slice(), b"ok".as_slice()),
            (b"x-empty\0", b"ok"),
            (b"x-value", b" leading"),
            (b"x-value", b"trailing\t"),
            (b"x-value", b"one\r\ntwo"),
            (b"connection", b"close"),
            (b"transfer-encoding", b"chunked"),
            (b"upgrade", b"websocket"),
            (b"te", b"gzip"),
            (b":method", b"GET"),
            (b":protocol", b"websocket"),
            (b":status", b"200"),
            (b"host", b"user@example.com"),
            (b"host", b"[invalid:ipv6]"),
            (b"host", b"%zz.example"),
        ] {
            assert!(request(&[(name, value)]).is_err(), "{name:?}: {value:?}");
        }
        for target in [
            b"".as_slice(),
            b"*",
            b"http://example.com/",
            b"/bad%",
            b"/fragment#x",
            b"/has space",
        ] {
            let head = fields(&[
                (b":method", b"GET"),
                (b":scheme", b"https"),
                (b":authority", b"example.com"),
                (b":path", target),
            ]);
            assert!(Head::validate(head, false).is_err(), "target {target:?}");
        }
    }

    #[test]
    fn connect_keeps_scheme_and_path_absent() {
        let head = Head::validate(
            fields(&[(b":method", b"CONNECT"), (b":authority", b"[::1]:443")]),
            false,
        )
        .unwrap();
        assert_eq!(head.method(), b"CONNECT");
        assert_eq!(head.path(), None);
        assert_eq!(head.scheme(), None);
        for authority in [
            b"example.com".as_slice(),
            b"example.com:",
            b":443",
            b"[::1]",
        ] {
            assert!(
                Head::validate(
                    fields(&[(b":method", b"CONNECT"), (b":authority", authority)]),
                    false
                )
                .is_err()
            );
        }
        assert!(
            Head::validate(
                fields(&[
                    (b":method", b"CONNECT"),
                    (b":authority", b"example.com:443"),
                    (b":path", b"/")
                ]),
                false
            )
            .is_err()
        );
    }

    #[test]
    fn duplicate_content_length_and_all_expect_lines_are_checked() {
        assert_eq!(
            request(&[(b"content-length", b"18446744073709551615")])
                .unwrap()
                .content_length(),
            Some(u64::MAX)
        );
        for value in [b"18446744073709551616".as_slice(), b"+1", b"1, 1", b""] {
            assert!(request(&[(b"content-length", value)]).is_err());
        }
        assert!(request(&[(b"content-length", b"1"), (b"content-length", b"1")]).is_err());
        assert_eq!(request(&[]).unwrap().expects_continue(), Ok(false));
        assert_eq!(
            request(&[
                (b"expect", b"100-continue, 100-Continue"),
                (b"expect", b"100-continue")
            ])
            .unwrap()
            .expects_continue(),
            Ok(true)
        );
        assert_eq!(
            request(&[(b"expect", b"100-continue"), (b"expect", b"other")])
                .unwrap()
                .expects_continue(),
            Err(RequestError::ExpectationFailed)
        );
        assert_eq!(
            request(&[(b"expect", b"")]).unwrap().expects_continue(),
            Err(RequestError::ExpectationFailed)
        );
    }

    #[test]
    fn cookie_combination_preserves_position_and_sensitive_union() {
        let mut fields = Fields::from_fields(&[
            Field::new(b":method", b"GET"),
            Field::new(b":scheme", b"https"),
            Field::new(b":path", b"/"),
            Field::new(b":authority", b"example.com"),
            Field::new(b"cookie", b"a=1"),
            Field::new(b"x-between", b"yes"),
            Field {
                name: b"cookie",
                value: b"b=2",
                sensitive: true,
            },
        ])
        .unwrap();
        let head = Head::validate(std::mem::take(&mut fields), false).unwrap();
        assert_eq!(
            head.fields_with_sensitive().collect::<Vec<_>>(),
            vec![
                (b"cookie".as_slice(), b"a=1; b=2".as_slice(), true),
                (b"x-between".as_slice(), b"yes".as_slice(), false),
            ]
        );
    }

    #[test]
    fn outgoing_heads_and_trailers_reject_invalid_wire_fields() {
        assert_eq!(
            validate_response(&[Field::new(b":status", b"200")], ResponseKind::Final),
            Ok(Some(200))
        );
        assert_eq!(
            validate_response(&[Field::new(b":status", b"100")], ResponseKind::Continue),
            Ok(Some(100))
        );
        assert_eq!(validate_response(&[], ResponseKind::Trailers), Ok(None));
        for section in [
            vec![Field::new(b":status", b"101")],
            vec![Field::new(b":status", b"600")],
            vec![Field::new(b":status", b"20x")],
            vec![Field::new(b"x", b"ok"), Field::new(b":status", b"200")],
            vec![
                Field::new(b":status", b"200"),
                Field::new(b":status", b"200"),
            ],
            vec![
                Field::new(b":status", b"200"),
                Field::new(b"x", b"bad\nvalue"),
            ],
            vec![
                Field::new(b":status", b"200"),
                Field::new(b"transfer-encoding", b"chunked"),
            ],
            vec![
                Field::new(b":status", b"204"),
                Field::new(b"content-length", b"0"),
            ],
        ] {
            assert!(validate_response(&section, ResponseKind::Final).is_err());
        }
        assert!(
            validate_response(&[Field::new(b":status", b"200")], ResponseKind::Trailers).is_err()
        );
        assert!(validate_trailers(&fields(&[(b"content-length", b"1")])).is_err());
        assert!(validate_trailers(&fields(&[(b":path", b"/")])).is_err());
        assert!(validate_trailers(&fields(&[(b"x-checksum", b"done")])).is_ok());
    }

    /// RFC 3986 3.2 and RFC 9110 4.2: the spellings of one authority, and what
    /// is none at all. `None` marks an authority that must be refused.
    #[test]
    fn authorities_are_compared_by_meaning_and_checked_by_grammar() {
        for (authority, host) in [
            ("a.example:443", Some("A.EXAMPLE")),
            ("a.example:0443", Some("a.example:443")),
            ("a%2dexample", Some("a-example")),
            ("a%2fb", Some("a%2Fb")),
            ("a.example:0", Some("a.example:000")),
            ("[2001:DB8:0:0::1]", Some("[2001:db8::1]:443")),
            ("[::ffff:192.0.2.1]:8443", Some("[::ffff:c000:201]:8443")),
            ("[v1F.Name:x]:8443", Some("[V1f.name:X]:8443")),
            ("a%2", None),
            ("a%2g", None),
            ("a.example:44x", None),
            ("a.example:443:443", None),
            ("user@a.example", None),
            ("a.example/", None),
            (":443", None),
            ("[", None),
            ("[]", None),
            ("[::1", None),
            ("[::1]x", None),
            ("[::1]]", None),
            ("[::1%25eth0]", None),
            ("[1::2::3]", None),
            ("[0000:0000:0000:0000:0000:ffff:255.255.255.2555]", None),
            ("[v.name]", None),
            ("[v1]", None),
            ("[v1.]", None),
            ("[v1.a", None),
            ("[v1.a b]", None),
            ("[vz.a]", None),
        ] {
            let with = |extra: &[(&[u8], &[u8])]| {
                let mut lines = vec![
                    (b":method".as_slice(), b"GET".as_slice()),
                    (b":scheme".as_slice(), b"https".as_slice()),
                    (b":path".as_slice(), b"/".as_slice()),
                    (b":authority".as_slice(), authority.as_bytes()),
                ];
                lines.extend_from_slice(extra);
                Head::validate(fields(&lines), false).is_ok()
            };
            assert_eq!(with(&[]), host.is_some(), "{authority}");
            if let Some(host) = host {
                assert!(with(&[(b"host", host.as_bytes())]), "{authority} = {host}");
                assert!(!with(&[(b"host", b"a.example:8443")]), "{authority}");
            }
        }
    }

    /// Validation may stop anywhere to let other connections run.
    #[test]
    fn validation_in_small_steps_gives_the_same_verdict() {
        let heads: [&[(&[u8], &[u8])]; 5] = [
            &[
                (b"host", b"example.com"),
                (b"content-length", b"12"),
                (b"te", b"trailers"),
            ],
            &[(b"host", b"example.org")],
            &[(b"x-value", b"one\ntwo")],
            &[(b"content-length", b"1x")],
            &[
                (b"expect", b"100-continue"),
                (b"cookie", b"a=b"),
                (b"x", b""),
            ],
        ];
        for extra in heads {
            let mut lines = vec![
                (b":method".as_slice(), b"GET".as_slice()),
                (b":scheme".as_slice(), b"https".as_slice()),
                (b":path".as_slice(), b"/a%2fpath?x=1".as_slice()),
                (b":authority".as_slice(), b"Example.COM:443".as_slice()),
            ];
            lines.extend_from_slice(extra);
            let fields = fields(&lines);
            let verdict = |step: usize| {
                let mut validator = Validator::new(false, false);
                for _ in 0..10_000 {
                    let mut budget = step;
                    let result = validator.poll(&fields, &mut budget);
                    assert!(budget < step, "work was not charged");
                    if let Some(result) = result {
                        return result.map(|_| ());
                    }
                    assert_eq!(budget, 0, "stopped early");
                }
                panic!("no verdict in steps of {step}");
            };
            let whole = verdict(8192);
            assert_eq!(whole.is_ok(), extra.len() == 3);
            for step in [1, 2, 3, 7, 64] {
                assert_eq!(verdict(step), whole, "{extra:?} in steps of {step}");
            }
        }
    }

    /// RFC 9113 8.3.1: http and https need an authority, other schemes may not.
    #[test]
    fn http_schemes_need_an_authority() {
        for (scheme, authority, valid) in [
            ("https", None, false),
            ("http", None, false),
            ("HTTPS", None, false),
            ("http", Some(""), false),
            ("https", Some(""), false),
            ("https", Some("a"), true),
            ("urn", None, true),
            ("urn", Some(""), true),
        ] {
            let mut lines = vec![
                (b":method".as_slice(), b"GET".as_slice()),
                (b":scheme", scheme.as_bytes()),
                (b":path", b"/"),
            ];
            lines.extend(authority.map(|value: &str| (b":authority".as_slice(), value.as_bytes())));
            let result = Head::validate(fields(&lines), false);
            assert_eq!(result.is_ok(), valid, "{scheme} {authority:?}");
        }
    }

    #[test]
    fn expect_accepts_only_whole_tokens() {
        for (value, expected) in [
            ("100-Continue", Ok(true)),
            (" , 100-continue ,, 100-continue", Ok(true)),
            ("100-continu", Err(RequestError::ExpectationFailed)),
            (
                "100-continu, 100-continue",
                Err(RequestError::ExpectationFailed),
            ),
            ("100-continue x", Err(RequestError::ExpectationFailed)),
            ("100- continue", Err(RequestError::ExpectationFailed)),
            ("100-continuee", Err(RequestError::ExpectationFailed)),
            (",", Err(RequestError::ExpectationFailed)),
        ] {
            let mut lines = vec![(b"expect".as_slice(), value.trim().as_bytes())];
            assert_eq!(
                request(&lines).unwrap().expects_continue(),
                expected,
                "{value}"
            );
            // A valid line never repairs a bad one, in either order.
            lines.insert(0, (b"expect", b"100-continue"));
            if expected.is_err() && value != "," {
                assert_eq!(
                    request(&lines).unwrap().expects_continue(),
                    expected,
                    "{value}"
                );
            }
        }
    }
}

#[cfg(test)]
mod exhaustive_syntax_tests {
    use super::*;
    use crate::hpack::Field;

    fn head(name: &[u8], value: &[u8]) -> Result<Head, RequestError> {
        Head::validate(
            Fields::from_fields(&[
                Field::new(b":method", b"GET"),
                Field::new(b":scheme", b"https"),
                Field::new(b":authority", b"example.com"),
                Field::new(b":path", b"/"),
                Field::new(name, value),
            ])
            .unwrap(),
            false,
        )
    }

    #[test]
    fn all_name_octets_follow_the_rfc_token_alphabet_and_lowercase_rule() {
        let punctuation = b"!#$%&'*+-.^_`|~";
        for byte in 0..=255 {
            let accepted = matches!(byte, b'a'..=b'z' | b'0'..=b'9') || punctuation.contains(&byte);
            assert_eq!(
                head(&[byte], b"value").is_ok(),
                accepted,
                "name octet {byte:#04x}"
            );
        }
    }

    #[test]
    fn all_value_octets_follow_field_value_and_edge_whitespace_rules() {
        for byte in 0..=255 {
            let interior = byte == b'\t' || matches!(byte, 0x20..=0x7e | 0x80..=0xff);
            let edge = interior && byte != b' ' && byte != b'\t';
            assert_eq!(
                head(b"x", &[b'a', byte, b'b']).is_ok(),
                interior,
                "interior {byte:#04x}"
            );
            assert_eq!(
                head(b"x", &[byte, b'b']).is_ok(),
                edge,
                "leading {byte:#04x}"
            );
            assert_eq!(
                head(b"x", &[b'a', byte]).is_ok(),
                edge,
                "trailing {byte:#04x}"
            );
        }
    }

    #[test]
    fn te_trailers_is_an_abnf_token_and_ipv6_hosts_compare_by_address() {
        for value in [b"trailers".as_slice(), b"Trailers", b"TRAILERS"] {
            assert!(head(b"te", value).is_ok());
        }
        for value in [b"gzip".as_slice(), b"trailers;q=1", b"trailers, gzip"] {
            assert!(head(b"te", value).is_err());
        }
        let fields = Fields::from_fields(&[
            Field::new(b":method", b"GET"),
            Field::new(b":scheme", b"https"),
            Field::new(b":authority", b"[2001:db8::1]"),
            Field::new(b":path", b"/"),
            Field::new(b"host", b"[2001:0DB8:0:0:0:0:0:1]:00443"),
        ])
        .unwrap();
        let validated = Head::validate(fields, false).unwrap();
        assert_eq!(validated.authority(), Some(b"[2001:db8::1]".as_slice()));
    }

    #[test]
    fn reset_content_cannot_advertise_a_nonzero_body() {
        assert!(
            validate_response(
                &[
                    Field::new(b":status", b"205"),
                    Field::new(b"content-length", b"0")
                ],
                ResponseKind::Final
            )
            .is_ok()
        );
        assert!(
            validate_response(
                &[
                    Field::new(b":status", b"205"),
                    Field::new(b"content-length", b"1")
                ],
                ResponseKind::Final
            )
            .is_err()
        );
    }
}
