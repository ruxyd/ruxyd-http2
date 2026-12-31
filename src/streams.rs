//! Generation-checked stream slots and single-owner work handoff.

use crate::{
    error::{ApiError, ErrorCode},
    flow::{ReceiveWindow, SendWindow},
};
use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StreamRef {
    pub(crate) index: u32,
    pub(crate) generation: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadyReason(u16);

impl ReadyReason {
    pub const INITIAL: Self = Self(1);
    pub const APPLICATION: Self = Self(2);
    pub const OUTPUT: Self = Self(4);
    pub const FLOW: Self = Self(8);
    pub const BODY: Self = Self(16);
    pub const TIMEOUT: Self = Self(32);
    pub const BODY_ERROR: Self = Self(64);
    pub fn contains(self, other: Self) -> bool {
        self.0 & other.0 != 0
    }
    fn merge(&mut self, other: Self) {
        self.0 |= other.0;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyError {
    TooLarge,
    Malformed,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClosedReason {
    Complete,
    PeerReset(u32),
    LocalReset(ErrorCode),
    Connection(ErrorCode),
    Timeout,
    Aborted,
}

/// Owns W without borrowing the connection, so sending a response while
/// polling W never requires re-entrant mutable access. Return synchronously
/// after every poll; asynchronous jobs belong inside W.
#[derive(Debug)]
#[must_use = "return the lease to its connection, or abort that connection"]
pub struct WorkLease<W> {
    owner: u64,
    pub stream: StreamRef,
    pub work: W,
    pub ready: ReadyReason,
    pub body_error: Option<BodyError>,
}

#[derive(Debug)]
pub struct Closed<W> {
    pub stream: StreamRef,
    pub reason: ClosedReason,
    pub work: W,
}

pub(crate) struct Stream<W> {
    pub id: u32,
    generation: u32,
    pub work: Option<W>,
    leased: bool,
    pub closed: Option<ClosedReason>,
    ready: ReadyReason,
    queued: bool,
    pub recv_window: ReceiveWindow,
    pub send_window: SendWindow,
    pub unreturned: usize,
    pub received: u64,
    pub content_length: Option<u64>,
    pub remote_end: bool,
    pub discard: bool,
    pub final_headers: bool,
    pub local_end: bool,
    pub end_drained: bool,
    pub application_request: bool,
    /// A protocol/body failure cannot pay down the rapid-reset balance even
    /// after its one-shot BodyError notification has been taken by the host.
    pub body_failed: bool,
    pub request_head_only: bool,
    pub response_content_length: Option<u64>,
    pub response_sent: u64,
    pub response_body_forbidden: bool,
    pub body_error: Option<BodyError>,
    /// Queued for output room, or for the connection's send window.
    pub waiting_output: bool,
    pub waiting_credit: bool,
    /// Waits for this stream's own send window.
    pub waiting_flow: bool,
    /// Its turn came and it has not asked for capacity since.
    pub turn: bool,
    /// The reset it waits to send. Set before it is queued for that.
    pub pending_reset: Option<ErrorCode>,
    /// Protocol-error cause retained for the local error budget. It becomes
    /// a wire cleanup reset only while our receive half remains open.
    pub cleanup_reset: Option<ErrorCode>,
    pub credit_queued: bool,
    pub output_progress: Option<std::time::Instant>,
}

/// Takes a stream out of a queue it is in at most once, and says whether it was.
pub(crate) fn unqueue(queue: &mut VecDeque<StreamRef>, reference: StreamRef) -> bool {
    let at = queue.iter().position(|&queued| queued == reference);
    at.is_some_and(|at| queue.remove(at).is_some())
}

pub(crate) struct Streams<W> {
    owner: u64,
    limit: usize,
    clock: u32,
    slots: Vec<Option<Stream<W>>>,
    free: Vec<usize>,
    /// By ID. New streams come at the back; the oldest, which usually end
    /// first, leave at the front.
    ids: VecDeque<(u32, StreamRef)>,
    ready: VecDeque<StreamRef>,
    closed: VecDeque<StreamRef>,
    active: usize,
    /// Streams whose work is with the caller.
    leases: usize,
}

impl<W> Streams<W> {
    pub(crate) fn new(owner: u64, limit: usize) -> Self {
        Self {
            owner,
            limit,
            clock: 0,
            slots: Vec::new(),
            free: Vec::new(),
            ids: VecDeque::new(),
            ready: VecDeque::new(),
            closed: VecDeque::new(),
            active: 0,
            leases: 0,
        }
    }

    pub(crate) fn available(&self) -> bool {
        self.active < self.limit && (!self.free.is_empty() || self.slots.len() < self.limit)
    }

    pub(crate) fn insert(
        &mut self,
        id: u32,
        send_window: i32,
        recv_window: ReceiveWindow,
    ) -> Result<StreamRef, ApiError> {
        if !self.available() {
            return Err(ApiError::InvalidState);
        }
        let Err(position) = self.position(id) else {
            return Err(ApiError::InvalidState);
        };
        let generation = self.clock.checked_add(1).ok_or(ApiError::InvalidState)?;
        self.clock = generation;
        let index = self.free.pop().unwrap_or(self.slots.len());
        let stream = Stream {
            id,
            generation,
            work: None,
            leased: false,
            closed: None,
            ready: ReadyReason::default(),
            queued: false,
            recv_window,
            send_window: SendWindow::new(send_window),
            unreturned: 0,
            received: 0,
            content_length: None,
            remote_end: false,
            discard: false,
            final_headers: false,
            local_end: false,
            end_drained: false,
            application_request: false,
            body_failed: false,
            request_head_only: false,
            response_content_length: None,
            response_sent: 0,
            response_body_forbidden: false,
            body_error: None,
            waiting_output: false,
            waiting_credit: false,
            turn: false,
            waiting_flow: false,
            pending_reset: None,
            cleanup_reset: None,
            credit_queued: false,
            output_progress: None,
        };
        if index == self.slots.len() {
            self.slots.push(Some(stream));
        } else {
            self.slots[index] = Some(stream);
        }
        let reference = StreamRef {
            index: index as u32,
            generation,
        };
        self.ids.insert(position, (id, reference));
        self.active += 1;
        Ok(reference)
    }

    /// Where this ID is among those of the streams, or belongs.
    fn position(&self, id: u32) -> Result<usize, usize> {
        self.ids.binary_search_by_key(&id, |&(id, _)| id)
    }

    pub(crate) fn find(&self, id: u32) -> Option<StreamRef> {
        self.position(id).ok().map(|at| self.ids[at].1)
    }

    pub(crate) fn get(&self, reference: StreamRef) -> Option<&Stream<W>> {
        self.slots
            .get(reference.index as usize)?
            .as_ref()
            .filter(|s| s.generation == reference.generation)
    }

    pub(crate) fn get_mut(&mut self, reference: StreamRef) -> Option<&mut Stream<W>> {
        self.slots
            .get_mut(reference.index as usize)?
            .as_mut()
            .filter(|s| s.generation == reference.generation)
    }

    /// The stream unless it has closed and only waits to be collected.
    pub(crate) fn open(&self, reference: StreamRef) -> Option<&Stream<W>> {
        self.get(reference).filter(|s| s.closed.is_none())
    }

    pub(crate) fn open_mut(&mut self, reference: StreamRef) -> Option<&mut Stream<W>> {
        self.get_mut(reference).filter(|s| s.closed.is_none())
    }

    /// The open stream with this ID.
    pub(crate) fn find_open(&self, id: u32) -> Option<StreamRef> {
        self.find(id).filter(|&r| self.open(r).is_some())
    }

    pub(crate) fn set_work(&mut self, reference: StreamRef, work: W) {
        self.get_mut(reference).unwrap().work = Some(work);
        self.notify(reference, ReadyReason::INITIAL);
    }

    pub(crate) fn notify(&mut self, reference: StreamRef, reason: ReadyReason) -> bool {
        let Some(stream) = self.open_mut(reference) else {
            return false;
        };
        stream.ready.merge(reason);
        if !stream.queued {
            stream.queued = true;
            self.ready.push_back(reference);
        }
        true
    }

    /// [`Self::notify`] ahead of the streams that became ready meanwhile.
    pub(crate) fn notify_first(&mut self, reference: StreamRef, reason: ReadyReason) {
        if self.notify(reference, reason) && self.ready.back() == Some(&reference) {
            self.ready.rotate_right(1);
        }
    }

    pub(crate) fn take_ready(&mut self) -> Option<WorkLease<W>> {
        while let Some(reference) = self.ready.pop_front() {
            let owner = self.owner;
            let Some(stream) = self.get_mut(reference) else {
                continue;
            };
            stream.queued = false;
            if stream.leased || stream.closed.is_some() {
                continue;
            }
            let Some(work) = stream.work.take() else {
                continue;
            };
            stream.leased = true;
            let lease = WorkLease {
                owner,
                stream: reference,
                work,
                ready: std::mem::take(&mut stream.ready),
                body_error: stream.body_error.take(),
            };
            self.leases += 1;
            return Some(lease);
        }
        None
    }

    pub(crate) fn return_work(&mut self, lease: WorkLease<W>) -> Result<(), WorkLease<W>> {
        if lease.owner != self.owner {
            return Err(lease);
        }
        let Some(stream) = self.get_mut(lease.stream) else {
            return Err(lease);
        };
        if !stream.leased || stream.work.is_some() {
            return Err(lease);
        }
        stream.leased = false;
        stream.work = Some(lease.work);
        if stream.closed.is_some() {
            self.closed.push_back(lease.stream);
        } else if stream.ready != ReadyReason::default() && !stream.queued {
            stream.queued = true;
            self.ready.push_back(lease.stream);
        }
        self.leases -= 1;
        Ok(())
    }

    pub(crate) fn close(&mut self, reference: StreamRef, reason: ClosedReason) -> bool {
        let Some(stream) = self.get_mut(reference) else {
            return false;
        };
        if stream.closed.is_some() {
            return false;
        }
        stream.closed = Some(reason);
        let leased = stream.leased;
        if std::mem::take(&mut stream.queued) {
            unqueue(&mut self.ready, reference);
        }
        self.active -= 1;
        if !leased {
            self.closed.push_back(reference);
        }
        true
    }

    pub(crate) fn take_closed(&mut self) -> Option<Closed<W>> {
        while let Some(reference) = self.closed.pop_front() {
            let stream = self.slots[reference.index as usize]
                .take()
                .expect("closed slot retained");
            let position = self.position(stream.id).expect("closed stream listed");
            self.ids.remove(position);
            self.free.push(reference.index as usize);
            // A refused stream can have no host W. Iterate rather than
            // recursing once per refused stream at the concurrency limit.
            if let Some(work) = stream.work {
                return Some(Closed {
                    stream: reference,
                    reason: stream.closed.unwrap(),
                    work,
                });
            }
        }
        None
    }

    pub(crate) fn active(&self) -> usize {
        self.active
    }
    pub(crate) fn refs(&self) -> impl Iterator<Item = StreamRef> + '_ {
        self.ids.iter().map(|&(_, r)| r)
    }
    /// Stable while a SETTINGS frame is pending: receive creates no other
    /// streams until that frame finishes, and settle cannot shrink the slab.
    pub(crate) fn slot_count(&self) -> usize {
        self.slots.len()
    }
    pub(crate) fn reference_at_slot(&self, index: usize) -> Option<StreamRef> {
        let stream = self.slots.get(index)?.as_ref()?;
        Some(StreamRef {
            index: index as u32,
            generation: stream.generation,
        })
    }
    pub(crate) fn has_leases(&self) -> bool {
        self.leases != 0
    }

    pub(crate) fn has_ready(&self) -> bool {
        !self.ready.is_empty()
    }
    pub(crate) fn has_closed(&self) -> bool {
        !self.closed.is_empty()
    }
    pub(crate) fn settle(&mut self) {
        if self.active != 0 || self.has_closed() || self.has_leases() {
            return;
        }
        self.slots.clear();
        self.slots.shrink_to_fit();
        self.free.clear();
        self.free.shrink_to_fit();
        self.ids.clear();
        self.ids.shrink_to_fit();
        self.ready.clear();
        self.ready.shrink_to_fit();
        self.closed.shrink_to_fit();
        // clock intentionally survives settle and all slab compaction.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_ready_is_automatic_and_notifications_coalesce() {
        let mut streams = Streams::new(10, 1);
        let s = streams.insert(1, 0, ReceiveWindow::default()).unwrap();
        streams.set_work(s, "work");
        streams.notify(s, ReadyReason::APPLICATION);
        let lease = streams.take_ready().unwrap();
        assert!(lease.ready.contains(ReadyReason::INITIAL));
        assert!(lease.ready.contains(ReadyReason::APPLICATION));
        assert!(streams.take_ready().is_none());
        streams.return_work(lease).unwrap();
        assert!(streams.take_ready().is_none());
    }

    #[test]
    fn close_while_leased_returns_work_once_and_stale_wakes_do_nothing() {
        let mut streams = Streams::new(10, 1);
        let first = streams.insert(1, 0, ReceiveWindow::default()).unwrap();
        streams.set_work(first, "first");
        let lease = streams.take_ready().unwrap();
        assert!(streams.close(first, ClosedReason::PeerReset(8)));
        assert!(!streams.available());
        assert!(streams.take_closed().is_none());
        streams.return_work(lease).unwrap();
        assert_eq!(streams.take_closed().unwrap().work, "first");
        let next = streams.insert(3, 0, ReceiveWindow::default()).unwrap();
        assert_ne!(first, next);
        assert!(!streams.notify(first, ReadyReason::APPLICATION));
        assert!(streams.get_mut(first).is_none());
        assert!(streams.take_closed().is_none());
    }

    #[test]
    fn wrong_connection_returns_the_unconsumed_lease_to_caller() {
        let mut first = Streams::new(10, 1);
        let mut second = Streams::new(11, 1);
        let a = first.insert(1, 0, ReceiveWindow::default()).unwrap();
        let b = second.insert(1, 0, ReceiveWindow::default()).unwrap();
        first.set_work(a, "first");
        second.set_work(b, "second");
        let lease = first.take_ready().unwrap();
        let lease = second.return_work(lease).unwrap_err();
        assert_eq!(lease.work, "first");
        first.return_work(lease).unwrap();
    }

    #[test]
    fn the_limit_counts_closed_streams_until_they_are_collected() {
        let mut streams = Streams::new(10, 2);
        let a = streams.insert(1, 0, ReceiveWindow::default()).unwrap();
        assert!(
            streams.insert(1, 0, ReceiveWindow::default()).is_err(),
            "one stream per ID"
        );
        streams.insert(3, 0, ReceiveWindow::default()).unwrap();
        assert!(!streams.available() && streams.insert(5, 0, ReceiveWindow::default()).is_err());
        streams.set_work(a, ());
        assert!(streams.close(a, ClosedReason::Complete));
        assert!(!streams.close(a, ClosedReason::Complete));
        // Its slot still holds the work nobody collected.
        assert!(!streams.available() && streams.has_closed());
        assert!(streams.take_closed().is_some());
        assert!(streams.available() && !streams.has_closed());
        streams.insert(5, 0, ReceiveWindow::default()).unwrap();
        assert_eq!((streams.active(), streams.slot_count()), (2, 2));
    }

    #[test]
    fn streams_are_found_by_id_whatever_the_order_they_end_in() {
        for order in [[0, 1, 2, 3], [3, 2, 1, 0], [2, 0, 3, 1]] {
            let mut streams = Streams::new(10, 4);
            let ids = [1, 5, 9, 11];
            let mut references =
                ids.map(|id| streams.insert(id, 0, ReceiveWindow::default()).unwrap());
            for (ended, &which) in order.iter().enumerate() {
                assert_eq!(streams.find(ids[which]), Some(references[which]));
                streams.set_work(references[which], ());
                assert!(streams.close(references[which], ClosedReason::Complete));
                assert!(!streams.has_ready(), "closed streams have no turn");
                assert_eq!(streams.take_closed().unwrap().stream, references[which]);
                for (index, &id) in ids.iter().enumerate() {
                    let open = !order[..=ended].contains(&index);
                    assert_eq!(streams.find(id), open.then_some(references[index]));
                }
            }
            references[0] = streams.insert(13, 0, ReceiveWindow::default()).unwrap();
            assert!(streams.refs().eq([references[0]]));
        }
    }

    #[test]
    fn storage_is_released_only_when_nothing_uses_it() {
        let mut streams = Streams::new(10, 2);
        let a = streams.insert(1, 0, ReceiveWindow::default()).unwrap();
        streams.set_work(a, ());
        streams.settle();
        assert_eq!(streams.slot_count(), 1, "active");
        assert!(streams.has_ready() && !streams.has_leases());
        let lease = streams.take_ready().unwrap();
        assert!(streams.has_leases() && !streams.has_ready());
        streams.close(a, ClosedReason::Complete);
        streams.settle();
        assert_eq!(streams.slot_count(), 1, "leased");
        streams.return_work(lease).unwrap();
        streams.settle();
        assert_eq!(streams.slot_count(), 1, "not collected");
        streams.take_closed().unwrap();
        streams.settle();
        assert_eq!(streams.slot_count(), 0);
        // A reference from before never matches a later stream.
        let b = streams.insert(1, 0, ReceiveWindow::default()).unwrap();
        assert!(a != b && streams.get(a).is_none());
    }

    #[test]
    fn an_urgent_stream_passes_the_others_once() {
        let mut streams = Streams::new(10, 3);
        let [a, b, c] =
            [1, 3, 5].map(|id| streams.insert(id, 0, ReceiveWindow::default()).unwrap());
        for reference in [a, b, c] {
            streams.set_work(reference, ());
        }
        // Already queued ahead of c: b keeps its place.
        streams.notify_first(b, ReadyReason::FLOW);
        let mut order = Vec::new();
        while let Some(lease) = streams.take_ready() {
            assert_eq!(lease.ready.contains(ReadyReason::FLOW), lease.stream == b);
            order.push(lease.stream);
            streams.return_work(lease).unwrap();
        }
        assert_eq!(order, [a, b, c]);
        streams.notify(a, ReadyReason::APPLICATION);
        streams.notify_first(c, ReadyReason::FLOW);
        assert_eq!(streams.take_ready().unwrap().stream, c);
        assert_eq!(streams.take_ready().unwrap().stream, a);
    }
}
