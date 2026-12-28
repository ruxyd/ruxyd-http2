//! Bounded, connection-local ALTSVC advertisement history (RFC 7838).
//!
//! Entries describe accepted output, not merely attempted output. The output
//! group carries a unique ID so cancelling an unsent advertisement cannot
//! invalidate a later replacement for the same origin.

use std::collections::VecDeque;

use crate::request::Head;

/// One default concurrency window of distinct origins. Eviction permits a
/// later re-advertisement; this is a memory bound, not an origin restriction.
pub const MAX_ADVERTISED_ORIGINS: usize = 128;
/// Bound both origin keys and effective values, including large custom
/// site values. An entry larger than this is sent without remembering it.
pub const MAX_ADVERTISEMENT_BYTES: usize = 64 * 1024;

/// Scheme, normalized host and effective port. Request URI spelling stays
/// untouched; this identity is used only to suppress duplicate advertisements.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Origin {
    secure: bool,
    host: Vec<u8>,
    /// Canonical decimal digits; retaining bytes avoids truncating a URI's
    /// syntactically valid port during a non-networking identity comparison.
    port: Vec<u8>,
}

impl Origin {
    /// Only validated http/https request heads have an advertising origin.
    /// CONNECT has no scheme, and non-HTTP schemes do not use Alt-Svc here.
    pub fn from_head(head: &Head) -> Option<Self> {
        let scheme = head.scheme()?;
        let secure = if scheme.eq_ignore_ascii_case(b"https") {
            true
        } else if scheme.eq_ignore_ascii_case(b"http") {
            false
        } else {
            return None;
        };
        let authority = head.authority().or_else(|| head.field(b"host"))?;
        let (host, port) = crate::request::normalized_authority(authority, Some(scheme));
        Some(Self {
            secure,
            host,
            port: port.unwrap_or_else(|| {
                if secure {
                    b"443".to_vec()
                } else {
                    b"80".to_vec()
                }
            }),
        })
    }

    pub fn scheme(&self) -> &'static [u8] {
        if self.secure { b"https" } else { b"http" }
    }
    pub fn host(&self) -> &[u8] {
        &self.host
    }
    pub fn port(&self) -> &[u8] {
        &self.port
    }

    fn byte_len(&self) -> usize {
        self.scheme().len() + self.host.len() + self.port.len()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AdvertisementId(u64);

#[derive(Debug)]
struct Entry {
    id: AdvertisementId,
    origin: Origin,
    value: Vec<u8>,
}

impl Entry {
    fn byte_len(&self) -> usize {
        self.origin.byte_len() + self.value.len()
    }
}

#[derive(Debug, Default)]
pub(crate) struct Advertisements {
    entries: VecDeque<Entry>,
    bytes: usize,
    sequence: u64,
}

impl Advertisements {
    pub(crate) fn should_send(&self, origin: &Origin, value: &[u8]) -> bool {
        !self
            .entries
            .iter()
            .any(|entry| &entry.origin == origin && entry.value == value)
    }

    /// Reserve an identity without recording that anything was sent. A
    /// blocked enqueue can reuse it; no accepted history changes yet.
    pub(crate) fn next_id(&self) -> Option<AdvertisementId> {
        self.sequence.checked_add(1).map(AdvertisementId)
    }

    /// Called only after the output queue atomically accepts the frame.
    /// A later change to clear, or A -> B -> A, replaces this current value.
    pub(crate) fn accepted(&mut self, id: AdvertisementId, origin: &Origin, value: &[u8]) {
        self.sequence = id.0;
        if let Some(at) = self
            .entries
            .iter()
            .position(|entry| &entry.origin == origin)
        {
            let old = self.entries.remove(at).unwrap();
            self.bytes -= old.byte_len();
        }
        let Some(bytes) = origin.byte_len().checked_add(value.len()) else {
            return;
        };
        if bytes > MAX_ADVERTISEMENT_BYTES {
            return;
        }
        while self.entries.len() >= MAX_ADVERTISED_ORIGINS
            || self.bytes + bytes > MAX_ADVERTISEMENT_BYTES
        {
            let old = self.entries.pop_front().expect("nonempty bounded history");
            self.bytes -= old.byte_len();
        }
        self.entries.push_back(Entry {
            id,
            origin: origin.clone(),
            value: value.to_vec(),
        });
        self.bytes += bytes;
    }

    pub(crate) fn invalidate(&mut self, id: AdvertisementId) {
        if let Some(at) = self.entries.iter().position(|entry| entry.id == id) {
            let old = self.entries.remove(at).unwrap();
            self.bytes -= old.byte_len();
        }
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
        self.bytes = 0;
        // Retain the sequence: a late old cancellation never matches a
        // newly accepted advertisement after reload/abort bookkeeping.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hpack::{Field, Fields};

    fn origin(scheme: &[u8], authority: &[u8]) -> Origin {
        let fields = Fields::from_fields(&[
            Field::new(b":method", b"GET"),
            Field::new(b":scheme", scheme),
            Field::new(b":path", b"/"),
            Field::new(b":authority", authority),
        ])
        .unwrap();
        Origin::from_head(&Head::validate(fields, false).unwrap()).unwrap()
    }

    fn accept(history: &mut Advertisements, origin: &Origin, value: &[u8]) -> AdvertisementId {
        let id = history.next_id().unwrap();
        history.accepted(id, origin, value);
        id
    }

    #[test]
    fn identity_uses_scheme_host_and_port_without_uri_rewriting() {
        assert_eq!(
            origin(b"https", b"EXAMPLE.com:443"),
            origin(b"HTTPS", b"%65xample.com")
        );
        assert_ne!(
            origin(b"http", b"example.com"),
            origin(b"https", b"example.com")
        );
        assert_ne!(
            origin(b"https", b"example.com:444"),
            origin(b"https", b"example.com")
        );
        assert_eq!(
            origin(b"https", b"[0:0:0:0:0:0:0:1]:443"),
            origin(b"https", b"[::1]")
        );
    }

    #[test]
    fn changes_clear_and_returning_to_old_values_advertise_again() {
        let mut history = Advertisements::default();
        let a = origin(b"https", b"a.example");
        let b = origin(b"https", b"b.example");
        assert!(history.should_send(&a, b"h3=\":443\""));
        accept(&mut history, &a, b"h3=\":443\"");
        assert!(!history.should_send(&a, b"h3=\":443\""));
        assert!(history.should_send(&b, b"h3=\":443\""));
        assert!(history.should_send(&a, b"clear"));
        accept(&mut history, &a, b"clear");
        assert!(!history.should_send(&a, b"clear"));
        assert!(history.should_send(&a, b"h3=\":443\""));
        accept(&mut history, &a, b"h3=\":443\"");
        assert!(!history.should_send(&a, b"h3=\":443\""));
    }

    #[test]
    fn cancelled_old_output_does_not_invalidate_a_new_value() {
        let mut history = Advertisements::default();
        let origin = origin(b"https", b"example.com");
        let old = accept(&mut history, &origin, b"h3=\":443\"");
        let new = accept(&mut history, &origin, b"clear");
        history.invalidate(old);
        assert!(!history.should_send(&origin, b"clear"));
        history.invalidate(new);
        assert!(history.should_send(&origin, b"clear"));
        let before_clear = accept(&mut history, &origin, b"clear");
        history.clear();
        let after_clear = accept(&mut history, &origin, b"clear");
        assert_ne!(before_clear, after_clear);
        history.invalidate(before_clear);
        assert!(!history.should_send(&origin, b"clear"));
    }

    #[test]
    fn count_and_byte_budgets_evict_old_origins_and_allow_readvertising() {
        let mut history = Advertisements::default();
        let oldest = origin(b"https", b"old.example");
        accept(&mut history, &oldest, b"clear");
        for n in 0..MAX_ADVERTISED_ORIGINS {
            let authority = format!("{n}.example");
            accept(
                &mut history,
                &origin(b"https", authority.as_bytes()),
                b"clear",
            );
        }
        assert_eq!(history.entries.len(), MAX_ADVERTISED_ORIGINS);
        assert!(history.should_send(&oldest, b"clear"));
        let large = vec![b'x'; MAX_ADVERTISEMENT_BYTES / 2];
        accept(&mut history, &oldest, &large);
        accept(&mut history, &origin(b"https", b"other.example"), &large);
        assert!(history.bytes <= MAX_ADVERTISEMENT_BYTES);
        assert!(history.entries.len() < MAX_ADVERTISED_ORIGINS);
        let huge = vec![b'x'; MAX_ADVERTISEMENT_BYTES + 1];
        accept(&mut history, &oldest, &huge);
        assert!(history.should_send(&oldest, &huge));
        assert!(history.bytes <= MAX_ADVERTISEMENT_BYTES);
    }
}
