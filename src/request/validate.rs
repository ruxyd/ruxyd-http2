//! Receive-side semantic validation with real byte and field cursors.
//!
//! A complete decoded section can be much larger than a poll's work budget.
//! Do not replace these cursors with a deferred whole-section validation call.
use super::{
    Head, RequestError, connection_specific, hex, is_tchar_lower, sub_delim, unreserved,
    without_controls,
};
use crate::hpack::Fields;

type Error = RequestError;
use RequestError::Malformed;

#[derive(Clone, Copy)]
pub(crate) enum Validated {
    Head(HeadParts),
    Trailers,
}

#[derive(Clone, Copy)]
pub(crate) struct HeadParts {
    method: usize,
    scheme: Option<usize>,
    authority: Option<usize>,
    path: Option<usize>,
    regular: Option<usize>,
    content_length: Option<u64>,
    expectation: Result<bool, Error>,
    /// There are lines to combine before [`Self::finish`].
    pub(crate) split_cookie: bool,
}

impl HeadParts {
    /// Cookie combination cannot move pseudo-fields or the first regular
    /// field, so the validated indices remain valid in the combined arena.
    pub(crate) fn finish(self, fields: Fields) -> Head {
        Head {
            method: self.method,
            scheme: self.scheme,
            authority: self.authority,
            path: self.path,
            regular: self.regular.unwrap_or(fields.len()),
            content_length: self.content_length,
            expectation: self.expectation,
            fields,
        }
    }
}

#[derive(Clone, Copy)]
enum Phase {
    Fields,
    Method,
    Structure,
    Authority(usize),
    Compare,
    Path,
    Scheme,
    Done,
}

#[derive(Clone, Copy)]
enum FieldPart {
    Begin,
    Name,
    Value,
    End,
}

#[derive(Clone, Copy)]
enum FieldKind {
    Other,
    ContentLength,
    Expect,
}

pub(crate) struct Validator {
    trailers: bool,
    /// [`crate::Config::browser_targets`].
    browser: bool,
    /// The scan of `:path` is past its first `?`.
    query: bool,
    phase: Phase,
    field: usize,
    part: FieldPart,
    kind: FieldKind,
    offset: usize,
    number: u64,
    percent: u8,
    method: Option<usize>,
    scheme: Option<usize>,
    authority: Option<usize>,
    path: Option<usize>,
    regular: Option<usize>,
    host: Option<usize>,
    content_length: Option<u64>,
    expectation: Result<bool, Error>,
    cookies: usize,
    expect: Expect,
    scanner: Option<AuthorityScanner>,
    normalized_authority: Option<CanonicalAuthority>,
    normalized_host: Option<CanonicalAuthority>,
}

impl Validator {
    pub(crate) fn new(trailers: bool, browser: bool) -> Self {
        Self {
            trailers,
            browser,
            query: false,
            phase: Phase::Fields,
            field: 0,
            part: FieldPart::Begin,
            kind: FieldKind::Other,
            offset: 0,
            number: 0,
            percent: 0,
            method: None,
            scheme: None,
            authority: None,
            path: None,
            regular: None,
            host: None,
            content_length: None,
            expectation: Ok(false),
            cookies: 0,
            expect: Expect::default(),
            scanner: None,
            normalized_authority: None,
            normalized_host: None,
        }
    }

    /// One operation covers one examined byte or a fixed-size state change.
    /// Allocation reserves an uninitialized arena once; no large arena copy,
    /// equality comparison or URI scan is hidden in a state transition.
    pub(crate) fn poll(
        &mut self,
        fields: &Fields,
        budget: &mut usize,
    ) -> Option<Result<Validated, Error>> {
        match self.advance(fields, budget) {
            Ok(false) => None,
            Ok(true) if self.trailers => Some(Ok(Validated::Trailers)),
            Ok(true) => Some(Ok(Validated::Head(HeadParts {
                method: self.method.unwrap(),
                scheme: self.scheme,
                authority: self.authority,
                path: self.path,
                regular: self.regular,
                content_length: self.content_length,
                expectation: self.expectation,
                split_cookie: self.cookies > 1,
            }))),
            Err(error) => Some(Err(error)),
        }
    }

    fn advance(&mut self, fields: &Fields, budget: &mut usize) -> Result<bool, Error> {
        while *budget != 0 {
            match self.phase {
                Phase::Fields => self.field_step(fields, budget)?,
                Phase::Method => {
                    let value = fields.get(self.method.unwrap()).1;
                    if value.is_empty() {
                        return Err(Malformed("invalid :method"));
                    }
                    let n = (value.len() - self.offset).min(*budget);
                    *budget -= n;
                    if !value[self.offset..self.offset + n]
                        .iter()
                        .all(|&b| is_tchar_lower(b) || b.is_ascii_uppercase())
                    {
                        return Err(Malformed("invalid :method"));
                    }
                    self.offset += n;
                    if self.offset == value.len() {
                        self.offset = 0;
                        self.phase = Phase::Structure;
                    }
                }
                Phase::Structure => {
                    *budget -= 1;
                    let method = fields.get(self.method.unwrap()).1;
                    if method == b"CONNECT" {
                        if self.scheme.is_some() || self.path.is_some() || self.authority.is_none()
                        {
                            return Err(Malformed("CONNECT pseudo-headers"));
                        }
                    } else {
                        let scheme = self.scheme.ok_or(Malformed("missing :scheme"))?;
                        self.path.ok_or(Malformed("missing :path"))?;
                        if http_scheme(fields.get(scheme).1) {
                            if self.authority.is_none() && self.host.is_none() {
                                return Err(Malformed("missing authority"));
                            }
                            if [self.authority, self.host]
                                .into_iter()
                                .flatten()
                                .any(|i| fields.get(i).1.is_empty())
                            {
                                return Err(Malformed("empty authority"));
                            }
                        }
                    }
                    self.phase = Phase::Authority(0);
                }
                Phase::Authority(which) => {
                    let index = if which == 0 {
                        self.authority
                    } else {
                        self.host
                    };
                    let Some(index) = index else {
                        *budget -= 1;
                        self.next_authority(which);
                        continue;
                    };
                    if self.scanner.is_none() {
                        self.scanner = Some(AuthorityScanner::new(
                            fields.get(index).1.len(),
                            which == 0 && fields.get(self.method.unwrap()).1 == b"CONNECT",
                            self.scheme.map(|i| fields.get(i).1),
                        ));
                    }
                    let scanner = self.scanner.as_mut().unwrap();
                    let Some(canonical) = scanner.poll(fields.get(index).1, budget)? else {
                        return Ok(false);
                    };
                    if which == 0 {
                        self.normalized_authority = Some(canonical);
                    } else {
                        self.normalized_host = Some(canonical);
                    }
                    self.scanner = None;
                    self.next_authority(which);
                }
                Phase::Compare => {
                    if let (Some(a), Some(b)) = (&self.normalized_authority, &self.normalized_host)
                    {
                        if a.host_end != b.host_end
                            || a.port_present != b.port_present
                            || a.bytes.len() != b.bytes.len()
                        {
                            return Err(Malformed(":authority differs from host"));
                        }
                        let n = (a.bytes.len() - self.offset).min(*budget);
                        *budget -= n;
                        if a.bytes[self.offset..self.offset + n]
                            != b.bytes[self.offset..self.offset + n]
                        {
                            return Err(Malformed(":authority differs from host"));
                        }
                        self.offset += n;
                        if self.offset != a.bytes.len() {
                            return Ok(false);
                        }
                    } else {
                        *budget -= 1;
                    }
                    self.normalized_authority = None;
                    self.normalized_host = None;
                    self.offset = 0;
                    self.phase = if self.path.is_some() {
                        Phase::Path
                    } else {
                        Phase::Done
                    };
                }
                Phase::Path => {
                    let path = fields.get(self.path.unwrap()).1;
                    if path.is_empty() {
                        return Err(Malformed("empty :path"));
                    }
                    if path == b"*" {
                        *budget -= 1;
                        if fields.get(self.method.unwrap()).1 != b"OPTIONS" {
                            return Err(Malformed("asterisk-form without OPTIONS"));
                        }
                        self.phase = Phase::Scheme;
                        continue;
                    }
                    if path[0] != b'/' {
                        return Err(Malformed(":path not origin-form"));
                    }
                    let n = (path.len() - self.offset).min(*budget);
                    *budget -= n;
                    for &b in &path[self.offset..self.offset + n] {
                        let accepted =
                            self.browser && self.percent == 0 && browser_byte(b, self.query);
                        if !accepted && !uri_byte(b, true, &mut self.percent) {
                            return Err(Malformed("invalid :path URI"));
                        }
                        self.query |= b == b'?';
                    }
                    self.offset += n;
                    if self.offset == path.len() {
                        if self.percent != 0 {
                            return Err(Malformed("invalid :path URI"));
                        }
                        self.offset = 0;
                        self.phase = Phase::Scheme;
                    }
                }
                Phase::Scheme => {
                    let scheme = fields.get(self.scheme.unwrap()).1;
                    if !scheme.first().is_some_and(u8::is_ascii_alphabetic) {
                        return Err(Malformed("invalid :scheme"));
                    }
                    let n = (scheme.len() - self.offset).min(*budget);
                    *budget -= n;
                    if !scheme[self.offset..self.offset + n]
                        .iter()
                        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
                    {
                        return Err(Malformed("invalid :scheme"));
                    }
                    self.offset += n;
                    if self.offset == scheme.len() {
                        self.phase = Phase::Done;
                    }
                }
                Phase::Done => {
                    *budget -= 1;
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    fn next_authority(&mut self, which: usize) {
        self.phase = if which == 0 {
            Phase::Authority(1)
        } else {
            Phase::Compare
        };
    }

    fn field_step(&mut self, fields: &Fields, budget: &mut usize) -> Result<(), Error> {
        match self.part {
            FieldPart::Begin => {
                *budget -= 1;
                if self.field == fields.len() {
                    self.phase = if self.trailers {
                        Phase::Done
                    } else {
                        self.method.ok_or(Malformed("missing :method"))?;
                        Phase::Method
                    };
                    self.offset = 0;
                    return Ok(());
                }
                let (name, value) = fields.get(self.field);
                if name.is_empty() {
                    return Err(Malformed("invalid field name"));
                }
                if let Some(pseudo) = name.strip_prefix(b":") {
                    if self.trailers || self.regular.is_some() {
                        return Err(Malformed(
                            "pseudo-header after regular field or in trailers",
                        ));
                    }
                    let slot = match pseudo {
                        b"method" => &mut self.method,
                        b"scheme" => &mut self.scheme,
                        b"authority" => &mut self.authority,
                        b"path" => &mut self.path,
                        _ => return Err(Malformed("unknown pseudo-header")),
                    };
                    if slot.replace(self.field).is_some() {
                        return Err(Malformed("duplicate pseudo-header"));
                    }
                } else {
                    self.regular.get_or_insert(self.field);
                    if connection_specific(name)
                        || (self.trailers && matches!(name, b"content-length" | b"host" | b"te"))
                    {
                        return Err(Malformed("connection-specific or forbidden trailer field"));
                    }
                    match name {
                        b"host" if self.host.replace(self.field).is_some() => {
                            return Err(Malformed("duplicate host"));
                        }
                        b"te" if !value.eq_ignore_ascii_case(b"trailers") => {
                            return Err(Malformed("TE other than trailers"));
                        }
                        b"content-length" if self.content_length.is_some() || value.is_empty() => {
                            return Err(Malformed("duplicate or invalid content-length"));
                        }
                        _ => {}
                    }
                }
                if value.first().is_some_and(|b| matches!(b, b' ' | b'\t'))
                    || value.last().is_some_and(|b| matches!(b, b' ' | b'\t'))
                {
                    return Err(Malformed("invalid field value"));
                }
                self.kind = match name {
                    b"content-length" => FieldKind::ContentLength,
                    b"expect" => FieldKind::Expect,
                    b"cookie" => {
                        self.cookies += 1;
                        FieldKind::Other
                    }
                    _ => FieldKind::Other,
                };
                self.number = 0;
                self.expect = Expect::default();
                self.offset = 0;
                self.part = FieldPart::Name;
            }
            FieldPart::Name => {
                let name = fields.get(self.field).0;
                let n = (name.len() - self.offset).min(*budget);
                *budget -= n;
                if name[0] != b':'
                    && !name[self.offset..self.offset + n]
                        .iter()
                        .all(|&b| is_tchar_lower(b))
                {
                    return Err(Malformed("invalid field name"));
                }
                self.offset += n;
                if self.offset == name.len() {
                    self.offset = 0;
                    self.part = FieldPart::Value;
                }
            }
            FieldPart::Value => {
                let value = fields.get(self.field).1;
                let n = (value.len() - self.offset).min(*budget);
                *budget -= n;
                let part = &value[self.offset..self.offset + n];
                if !without_controls(part) {
                    return Err(Malformed("invalid field value"));
                }
                let interpreted = match self.kind {
                    FieldKind::Other => &[],
                    FieldKind::ContentLength | FieldKind::Expect => part,
                };
                for &b in interpreted {
                    match self.kind {
                        FieldKind::ContentLength => {
                            if !b.is_ascii_digit() {
                                return Err(Malformed("invalid content-length"));
                            }
                            self.number = self
                                .number
                                .checked_mul(10)
                                .and_then(|n| n.checked_add(u64::from(b - b'0')))
                                .ok_or(Malformed("invalid content-length"))?;
                        }
                        FieldKind::Expect => self.expect.byte(b),
                        FieldKind::Other => {}
                    }
                }
                self.offset += n;
                if self.offset == value.len() {
                    self.part = FieldPart::End;
                }
            }
            FieldPart::End => {
                *budget -= 1;
                match self.kind {
                    FieldKind::ContentLength => self.content_length = Some(self.number),
                    FieldKind::Expect => {
                        self.expect.end_token();
                        if self.expect.invalid || !self.expect.any {
                            self.expectation = Err(Error::ExpectationFailed);
                        } else if self.expectation.is_ok() {
                            self.expectation = Ok(true);
                        }
                    }
                    FieldKind::Other => {}
                }
                self.field += 1;
                self.part = FieldPart::Begin;
            }
        }
        Ok(())
    }
}

fn http_scheme(scheme: &[u8]) -> bool {
    scheme.eq_ignore_ascii_case(b"http") || scheme.eq_ignore_ascii_case(b"https")
}

/// What [`crate::Config::browser_targets`] adds. A path keeps its `\` and
/// its incomplete escapes refused: browsers send neither, and servers do not
/// agree on what they mean.
fn browser_byte(b: u8, query: bool) -> bool {
    matches!(b, b'[' | b']' | b'^' | b'|') || (query && b"%\\`{}".contains(&b))
}

fn uri_byte(b: u8, target: bool, percent: &mut u8) -> bool {
    if *percent != 0 {
        *percent -= 1;
        b.is_ascii_hexdigit()
    } else if b == b'%' {
        *percent = 2;
        true
    } else {
        unreserved(b) || sub_delim(b) || (target && matches!(b, b':' | b'@' | b'/' | b'?'))
    }
}

#[derive(Default)]
struct Expect {
    matched: usize,
    whitespace: bool,
    any: bool,
    invalid: bool,
}

impl Expect {
    fn byte(&mut self, byte: u8) {
        if self.invalid {
            return;
        }
        if byte == b',' {
            self.end_token();
        } else if byte.is_ascii_whitespace() {
            self.whitespace |= self.matched != 0;
        } else if self.whitespace
            || b"100-continue".get(self.matched).copied() != Some(byte.to_ascii_lowercase())
        {
            self.invalid = true;
        } else {
            self.matched += 1;
        }
    }
    fn end_token(&mut self) {
        if self.matched != 0 {
            self.invalid |= self.matched != b"100-continue".len();
            self.any = true;
        }
        self.matched = 0;
        self.whitespace = false;
    }
}

struct CanonicalAuthority {
    bytes: Vec<u8>,
    host_end: usize,
    port_present: bool,
}

/// The longest RFC 3986 IPv6 spelling embeds dotted IPv4: six 4-digit
/// components, separators, and four 3-digit decimal IPv4 components (45).
/// IPvFuture has an independent streaming grammar and no such length bound.
const MAX_IPV6_TEXT: usize = 45;

#[derive(Clone, Copy)]
enum AuthorityPhase {
    Start,
    RegName,
    LiteralStart,
    Ipv6,
    FutureVersion(bool),
    FutureAddress(bool),
    AfterLiteral,
    Port,
}

struct AuthorityScanner {
    phase: AuthorityPhase,
    offset: usize,
    bytes: Vec<u8>,
    host_end: usize,
    percent: u8,
    first_hex: u8,
    ipv6: [u8; MAX_IPV6_TEXT],
    ipv6_len: usize,
    port_digits: bool,
    require_port: bool,
    default_port: &'static [u8],
}

impl AuthorityScanner {
    fn new(length: usize, require_port: bool, scheme: Option<&[u8]>) -> Self {
        Self {
            phase: AuthorityPhase::Start,
            offset: 0,
            bytes: Vec::with_capacity(length),
            host_end: 0,
            percent: 0,
            first_hex: 0,
            ipv6: [0; MAX_IPV6_TEXT],
            ipv6_len: 0,
            port_digits: false,
            require_port,
            default_port: match scheme {
                Some(s) if s.eq_ignore_ascii_case(b"http") => b"80",
                Some(s) if s.eq_ignore_ascii_case(b"https") => b"443",
                _ => b"",
            },
        }
    }

    fn poll(
        &mut self,
        value: &[u8],
        budget: &mut usize,
    ) -> Result<Option<CanonicalAuthority>, Error> {
        while *budget != 0 {
            *budget -= 1;
            if self.offset == value.len() {
                let in_port = matches!(self.phase, AuthorityPhase::Port);
                if !matches!(
                    self.phase,
                    AuthorityPhase::Start
                        | AuthorityPhase::RegName
                        | AuthorityPhase::AfterLiteral
                        | AuthorityPhase::Port
                ) || self.percent != 0
                    || (self.require_port && (!in_port || !self.port_digits))
                {
                    return Err(Malformed("invalid authority"));
                }
                if in_port {
                    if self.port_digits && self.bytes.len() == self.host_end {
                        self.bytes.push(b'0');
                    }
                    if &self.bytes[self.host_end..] == self.default_port {
                        self.bytes.truncate(self.host_end);
                    }
                } else {
                    self.host_end = self.bytes.len();
                }
                return Ok(Some(CanonicalAuthority {
                    host_end: self.host_end,
                    port_present: self.bytes.len() != self.host_end,
                    bytes: std::mem::take(&mut self.bytes),
                }));
            }
            let byte = value[self.offset];
            self.offset += 1;
            self.byte(byte)?;
        }
        Ok(None)
    }

    fn byte(&mut self, byte: u8) -> Result<(), Error> {
        let invalid = || Malformed("invalid authority");
        if matches!(self.phase, AuthorityPhase::Start) {
            if byte == b'[' {
                self.bytes.push(byte);
                self.phase = AuthorityPhase::LiteralStart;
                return Ok(());
            }
            if byte == b':' {
                return Err(invalid());
            }
            self.phase = AuthorityPhase::RegName;
        }
        match self.phase {
            AuthorityPhase::RegName => {
                if self.percent != 0 {
                    if !byte.is_ascii_hexdigit() {
                        return Err(invalid());
                    }
                    self.percent -= 1;
                    if self.percent == 1 {
                        self.first_hex = byte;
                    } else {
                        let decoded = hex(self.first_hex) * 16 + hex(byte);
                        if unreserved(decoded) {
                            self.bytes.push(decoded.to_ascii_lowercase());
                        } else {
                            self.bytes.extend_from_slice(&[
                                b'%',
                                self.first_hex.to_ascii_uppercase(),
                                byte.to_ascii_uppercase(),
                            ]);
                        }
                    }
                } else if byte == b':' {
                    self.host_end = self.bytes.len();
                    self.phase = AuthorityPhase::Port;
                } else if byte == b'%' {
                    self.percent = 2;
                } else if unreserved(byte) || sub_delim(byte) {
                    self.bytes.push(byte.to_ascii_lowercase());
                } else {
                    return Err(invalid());
                }
            }
            AuthorityPhase::LiteralStart => {
                if matches!(byte, b'v' | b'V') {
                    self.bytes.push(b'v');
                    self.phase = AuthorityPhase::FutureVersion(false);
                } else {
                    self.phase = AuthorityPhase::Ipv6;
                    self.ipv6_byte(byte)?;
                }
            }
            AuthorityPhase::Ipv6 => self.ipv6_byte(byte)?,
            AuthorityPhase::FutureVersion(digits) => {
                if byte == b'.' && digits {
                    self.bytes.push(byte);
                    self.phase = AuthorityPhase::FutureAddress(false);
                } else if byte.is_ascii_hexdigit() {
                    self.bytes.push(byte.to_ascii_lowercase());
                    self.phase = AuthorityPhase::FutureVersion(true);
                } else {
                    return Err(invalid());
                }
            }
            AuthorityPhase::FutureAddress(any) => {
                if byte == b']' && any {
                    self.bytes.push(byte);
                    self.phase = AuthorityPhase::AfterLiteral;
                } else if unreserved(byte) || sub_delim(byte) || byte == b':' {
                    self.bytes.push(byte.to_ascii_lowercase());
                    self.phase = AuthorityPhase::FutureAddress(true);
                } else {
                    return Err(invalid());
                }
            }
            AuthorityPhase::AfterLiteral => {
                if byte != b':' {
                    return Err(invalid());
                }
                self.host_end = self.bytes.len();
                self.phase = AuthorityPhase::Port;
            }
            AuthorityPhase::Port => {
                if !byte.is_ascii_digit() {
                    return Err(invalid());
                }
                self.port_digits = true;
                if byte != b'0' || self.bytes.len() != self.host_end {
                    self.bytes.push(byte);
                }
            }
            AuthorityPhase::Start => unreachable!(),
        }
        Ok(())
    }

    fn ipv6_byte(&mut self, byte: u8) -> Result<(), Error> {
        if byte == b']' {
            let ip = std::str::from_utf8(&self.ipv6[..self.ipv6_len])
                .ok()
                .and_then(|text| text.parse::<std::net::Ipv6Addr>().ok())
                .ok_or(Malformed("invalid authority"))?;
            self.bytes.clear();
            self.bytes.extend_from_slice(format!("[{ip}]").as_bytes());
            self.phase = AuthorityPhase::AfterLiteral;
        } else {
            let slot = self
                .ipv6
                .get_mut(self.ipv6_len)
                .ok_or(Malformed("invalid authority"))?;
            *slot = byte;
            self.ipv6_len += 1;
        }
        Ok(())
    }
}

/// Canonical origin key after validation. The receive path retains the same
/// scanner's arena and compares it incrementally instead of calling this
/// synchronous, application-facing conversion.
pub(crate) fn normalized_authority(
    value: &[u8],
    scheme: Option<&[u8]>,
) -> (Vec<u8>, Option<Vec<u8>>) {
    let mut scanner = AuthorityScanner::new(value.len(), false, scheme);
    let mut canonical = loop {
        let mut work = usize::MAX;
        if let Some(canonical) = scanner
            .poll(value, &mut work)
            .expect("caller validated authority")
        {
            break canonical;
        }
    };
    let port = canonical
        .port_present
        .then(|| canonical.bytes.split_off(canonical.host_end));
    (canonical.bytes, port)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hpack::{Combining, Field};

    fn fields(extra: &[(&[u8], &[u8])]) -> Fields {
        Fields::try_from_iter(
            [
                (b":method".as_slice(), b"GET".as_slice()),
                (b":scheme", b"https"),
                (b":path", b"/"),
            ]
            .into_iter()
            .chain(extra.iter().copied())
            .map(|(name, value)| Field::new(name, value)),
        )
        .unwrap()
    }

    fn validate(fields: Fields, grant: usize) -> Result<Head, Error> {
        let mut validator = Validator::new(false, false);
        let parts = loop {
            let mut work = grant;
            if let Some(result) = validator.poll(&fields, &mut work) {
                let Validated::Head(parts) = result? else {
                    panic!("head validator returned trailers");
                };
                break parts;
            }
            assert_ne!(work, grant, "every nonterminal poll must advance");
        };
        let lines = fields.iter().filter(|field| field.0 == b"cookie").count();
        assert_eq!(parts.split_cookie, lines > 1);
        if !parts.split_cookie {
            return Ok(parts.finish(fields));
        }
        let mut combine = Combining::new(fields, b"cookie", b"; ");
        loop {
            let mut work = grant;
            if let Some(fields) = combine.poll(&mut work) {
                return Ok(parts.finish(fields));
            }
            assert_ne!(work, grant, "every nonterminal combination must advance");
        }
    }

    #[test]
    fn single_operation_grants_keep_uri_normalization_and_cookie_semantics() {
        for grant in [1, 2, 7, 8192] {
            let head = validate(
                fields(&[
                    (b":authority", b"Ex%61mple.COM:00443"),
                    (b"host", b"example.com"),
                    (b"cookie", b"a=1"),
                    (b"x-between", b"present"),
                    (b"cookie", b"b=2"),
                    (b"expect", b", 100-CoNtInUe, ,100-continue,"),
                ]),
                grant,
            )
            .unwrap();
            assert_eq!(head.authority(), Some(b"Ex%61mple.COM:00443".as_slice()));
            assert_eq!(head.field(b"cookie"), Some(b"a=1; b=2".as_slice()));
            assert_eq!(head.fields().nth(2).unwrap().0, b"x-between");
            assert_eq!(head.expects_continue(), Ok(true));
        }
    }

    #[test]
    fn bad_final_value_or_uri_byte_is_not_examined_ahead_of_its_cursor() {
        for name in [b"x-long".as_slice(), b":path"] {
            let mut long = vec![b'a'; 128 * 1024];
            long[0] = b'/';
            *long.last_mut().unwrap() = if name == b":path" { b'%' } else { 0 };
            let fields = if name == b":path" {
                Fields::try_from_iter([
                    Field::new(b":method", b"GET"),
                    Field::new(b":scheme", b"https"),
                    Field::new(b":authority", b"example.com"),
                    Field::new(name, &long),
                ])
                .unwrap()
            } else {
                fields(&[(b":authority", b"example.com"), (name, &long)])
            };
            let mut validator = Validator::new(false, false);
            let mut spent = 0;
            loop {
                let mut work = 8192;
                let result = validator.poll(&fields, &mut work);
                spent += 8192 - work;
                if let Some(result) = result {
                    assert!(result.is_err());
                    assert!(spent >= long.len());
                    break;
                }
                if spent < long.len() {
                    assert!(
                        validator.field < fields.len() || matches!(validator.phase, Phase::Path)
                    );
                }
            }
        }
    }

    #[test]
    fn authority_comparison_copies_and_compares_a_bounded_prefix_per_poll() {
        let upper = vec![b'X'; 128 * 1024];
        let lower = vec![b'x'; upper.len()];
        let fields = fields(&[(b":authority", &upper), (b"host", &lower)]);
        let mut validator = Validator::new(false, false);
        loop {
            assert!(validator.poll(&fields, &mut 1024).is_none());
            if matches!(validator.phase, Phase::Compare) {
                break;
            }
        }
        let before = validator.offset;
        assert!(before < upper.len());
        assert!(validator.poll(&fields, &mut 17).is_none());
        assert_eq!(validator.offset, before + 17);
        loop {
            if let Some(result) = validator.poll(&fields, &mut 8192) {
                let Validated::Head(parts) = result.unwrap() else {
                    panic!("head validator returned trailers");
                };
                assert_eq!(parts.finish(fields).authority(), Some(upper.as_slice()));
                break;
            }
        }
    }

    #[test]
    fn literal_authority_grammar_distinguishes_bounded_ipv6_and_streamed_ipvfuture() {
        for grant in [1, 5, 8192] {
            validate(
                fields(&[
                    (
                        b":authority",
                        b"[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255]:443",
                    ),
                    (b"host", b"[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]"),
                ]),
                grant,
            )
            .unwrap();
            let mut future = b"[v1234.".to_vec();
            future.extend_from_slice(&vec![b'A'; 1024]);
            future.extend_from_slice(b"]:000443");
            let host = future[..future.len() - 7].to_ascii_lowercase();
            validate(fields(&[(b":authority", &future), (b"host", &host)]), grant).unwrap();
            for bad in [
                b"[::1".as_slice(),
                b"[v1.]",
                b"[v.abc]",
                b"[::1]:x",
                b":443",
                b"a%2",
            ] {
                assert!(
                    validate(fields(&[(b":authority", bad)]), grant).is_err(),
                    "{bad:?}"
                );
            }
        }
    }

    #[test]
    fn trailers_and_expectations_use_the_same_byte_cursor_as_heads() {
        let mut value = vec![b'a'; 16 * 1024];
        *value.last_mut().unwrap() = b'\r';
        let trailers = Fields::from_fields(&[Field::new(b"x-check", &value)]).unwrap();
        let mut validator = Validator::new(true, false);
        let mut spent = 0;
        loop {
            let mut work = 17;
            if let Some(result) = validator.poll(&trailers, &mut work) {
                assert!(result.is_err());
                spent += 17 - work;
                assert!(spent >= value.len());
                break;
            }
            spent += 17 - work;
        }
        for expect in [
            b"100-continue, something".as_slice(),
            b"100- continue",
            b", ,",
        ] {
            let head = validate(fields(&[(b":authority", b"x"), (b"expect", expect)]), 1).unwrap();
            assert_eq!(head.expects_continue(), Err(Error::ExpectationFailed));
        }
    }
}
