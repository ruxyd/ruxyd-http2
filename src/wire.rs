//! Bytes on their way to a transport: small pieces gathered in one buffer,
//! with large content referenced in between instead of being copied.

use bytes::{Buf, Bytes};
use std::{collections::VecDeque, io::IoSlice};

/// Most pieces [`Wire::slices`] describes at once: more than a batch of full
/// default frames has. Whatever is left out follows in the next write.
pub const MAX_SLICES: usize = 16;

/// An ordered queue of bytes consumed from its front.
#[derive(Debug, Default)]
pub struct Wire {
    copied: Vec<u8>,
    /// Consumed bytes of `copied`.
    at: usize,
    /// Content that goes out before `copied[offset..]`, by rising offset.
    shared: VecDeque<(usize, Bytes)>,
    len: usize,
}

impl Wire {
    /// Unconsumed bytes.
    pub fn len(&self) -> usize {
        self.len
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// Bytes the gathering buffer holds without growing.
    pub fn capacity(&self) -> usize {
        self.copied.capacity()
    }
    pub fn reserve(&mut self, bytes: usize) {
        self.copied.reserve(bytes);
    }

    pub fn copy(&mut self, bytes: &[u8]) {
        self.copied.extend_from_slice(bytes);
        self.len += bytes.len();
    }
    pub fn share(&mut self, content: Bytes) {
        if !content.is_empty() {
            self.len += content.len();
            self.shared.push_back((self.copied.len(), content));
        }
    }

    /// Forget everything, releasing shared content but keeping the memory.
    pub fn clear(&mut self) {
        self.copied.clear();
        self.at = 0;
        self.shared.clear();
        self.len = 0;
    }

    /// Exchange the whole queue for the memory of the empty `buffer`, if one
    /// buffer holds every byte and none was consumed.
    pub fn move_into(&mut self, buffer: &mut Vec<u8>) -> bool {
        debug_assert!(buffer.is_empty());
        let whole = self.shared.is_empty() && self.at == 0;
        if whole {
            std::mem::swap(&mut self.copied, buffer);
            self.len = 0;
        }
        whole
    }

    /// Consume `n` bytes. Shared content is released as soon as it is used.
    pub fn advance(&mut self, mut n: usize) {
        assert!(n <= self.len, "consumed more than was queued");
        self.len -= n;
        while n != 0 {
            let end = self.shared.front().map_or(self.copied.len(), |s| s.0);
            let copied = n.min(end - self.at);
            self.at += copied;
            n -= copied;
            if n == 0 {
                break;
            }
            let (_, content) = self.shared.front_mut().expect("queued bytes");
            let used = n.min(content.len());
            content.advance(used);
            n -= used;
            if content.is_empty() {
                self.shared.pop_front();
            }
        }
        if self.len == 0 {
            self.clear();
        }
    }

    /// Describe up to `max` bytes from the front, in order.
    pub fn slices<'a, 'b>(
        &'a self,
        mut max: usize,
        out: &'b mut [IoSlice<'a>; MAX_SLICES],
    ) -> &'b [IoSlice<'a>] {
        let mut count = 0;
        let mut at = self.at;
        let mut shared = self.shared.iter();
        loop {
            let next = shared.next();
            let end = next.map_or(self.copied.len(), |s| s.0);
            let content = next.map_or(&[][..], |s| &s.1[..]);
            for piece in [&self.copied[at..end], content] {
                let piece = &piece[..piece.len().min(max)];
                if piece.is_empty() {
                    continue;
                }
                if count == MAX_SLICES {
                    return out;
                }
                out[count] = IoSlice::new(piece);
                count += 1;
                max -= piece.len();
            }
            at = end;
            if next.is_none() || max == 0 {
                return &out[..count];
            }
        }
    }

    /// A copy of the unconsumed bytes.
    pub fn to_vec(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(self.len);
        let mut at = self.at;
        for (end, content) in &self.shared {
            bytes.extend_from_slice(&self.copied[at..*end]);
            bytes.extend_from_slice(content);
            at = *end;
        }
        bytes.extend_from_slice(&self.copied[at..]);
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> (Wire, Vec<u8>, Bytes) {
        let content = Bytes::from((0..50).collect::<Vec<u8>>());
        let mut wire = Wire::default();
        wire.share(content.slice(..10));
        wire.copy(b"head");
        wire.share(content.slice(10..30));
        wire.share(content.slice(30..));
        wire.share(Bytes::new());
        wire.copy(b"tail");
        let mut expected = (0..10).collect::<Vec<u8>>();
        expected.extend_from_slice(b"head");
        expected.extend(10..50);
        expected.extend_from_slice(b"tail");
        (wire, expected, content)
    }

    fn joined(wire: &Wire, max: usize) -> Vec<u8> {
        let mut out = [IoSlice::new(&[]); MAX_SLICES];
        wire.slices(max, &mut out)
            .iter()
            .fold(vec![], |mut all, piece| {
                assert!(!piece.is_empty());
                all.extend_from_slice(piece);
                all
            })
    }

    #[test]
    fn every_split_keeps_the_order_and_releases_used_content() {
        let (_, expected, _) = sample();
        for step in 1..=expected.len() {
            let (mut wire, _, content) = sample();
            let mut seen = Vec::new();
            while !wire.is_empty() {
                assert_eq!(wire.to_vec(), expected[seen.len()..]);
                assert_eq!(joined(&wire, usize::MAX), wire.to_vec());
                let piece = joined(&wire, step);
                assert_eq!(piece.len(), step.min(wire.len()));
                wire.advance(piece.len());
                seen.extend_from_slice(&piece);
            }
            assert_eq!(seen, expected);
            assert!(content.is_unique());
            wire.copy(b"next");
            assert_eq!(wire.to_vec(), b"next");
        }
    }

    #[test]
    fn only_an_unshared_unconsumed_queue_moves_whole() {
        let mut wire = Wire::default();
        let mut buffer = Vec::new();
        wire.copy(b"ab");
        assert!(wire.move_into(&mut buffer));
        assert_eq!((&buffer[..], wire.len()), (&b"ab"[..], 0));
        buffer.clear();
        wire.copy(b"cd");
        wire.advance(1);
        assert!(!wire.move_into(&mut buffer));
        wire.clear();
        wire.share(Bytes::from_static(b"e"));
        assert!(!wire.move_into(&mut buffer));
        assert_eq!((buffer.len(), wire.to_vec()), (0, b"e".to_vec()));
    }

    #[test]
    fn a_long_queue_is_described_in_parts() {
        let mut wire = Wire::default();
        for _ in 0..MAX_SLICES {
            wire.copy(b"h");
            wire.share(Bytes::from_static(b"body"));
        }
        let first = joined(&wire, usize::MAX);
        assert_eq!(first.len(), MAX_SLICES / 2 * 5);
        wire.advance(first.len());
        assert_eq!(joined(&wire, usize::MAX), first);
    }
}
