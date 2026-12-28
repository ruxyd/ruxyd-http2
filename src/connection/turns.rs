//! First-come order for what all streams of a connection share: its send
//! window and its bounded output. Waking every blocked stream instead would
//! hand each small gain to the same few, and new requests would overtake.
use super::*;

/// Streams waiting for one shared resource, oldest first. A stream's own flag
/// says whether it is queued, so it is queued once.
#[derive(Default)]
pub(super) struct Turns {
    waiting: std::collections::VecDeque<StreamRef>,
    /// Waiters at the front not yet visited since the resource last grew.
    unvisited: usize,
}

impl Turns {
    fn push(&mut self, reference: StreamRef) {
        self.waiting.push_back(reference);
    }
    /// The resource grew: each current waiter gets one visit. One that blocks
    /// again queues behind them for the next gain.
    pub(super) fn retry(&mut self) {
        self.unvisited = self.waiting.len();
    }
    pub(super) fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }
    pub(super) fn settle(&mut self) {
        self.waiting.shrink_to_fit();
    }
    fn pop(&mut self) -> Option<StreamRef> {
        self.unvisited = self.unvisited.checked_sub(1)?;
        self.waiting.pop_front()
    }
    /// Visits only follow the order, so one lost to a closed waiter is made up
    /// for by keeping every remaining waiter unvisited.
    fn remove(&mut self, reference: StreamRef) {
        let before = self.waiting.len();
        self.waiting.retain(|&r| r != reference);
        if self.unvisited != 0 && self.waiting.len() != before {
            self.retry();
        }
    }
}

impl<W> Connection<W> {
    pub(super) fn wait_output(&mut self, reference: StreamRef) {
        let stream = self.streams.open_mut(reference);
        if stream.is_some_and(|s| !std::mem::replace(&mut s.waiting_output, true)) {
            self.output_turns.push(reference);
        }
    }

    pub(super) fn wait_credit(&mut self, reference: StreamRef) {
        let stream = self.streams.open_mut(reference);
        if stream.is_some_and(|s| !std::mem::replace(&mut s.waiting_credit, true)) {
            self.credit_turns.push(reference);
        }
    }

    /// Queued DATA that only a window can release does not hold the remaining
    /// room back from other streams.
    fn output_turn_due(&self) -> bool {
        self.output_turns.unvisited != 0
            && !self.settings_block_data()
            && (self.output.data_room() >= OUTPUT_RESUME_ROOM || !self.output_ready(false))
    }

    fn credit_turn_due(&self) -> bool {
        self.credit_turns.unvisited != 0
            && !self.settings_block_data()
            && self.send_window.available() != 0
    }

    pub(super) fn turn_due(&self) -> bool {
        self.output_turn_due() || self.credit_turn_due()
    }

    /// Makes the next waiter the first ready stream. One at a time, so that
    /// each sees what the previous one left.
    pub(super) fn give_turn(&mut self) {
        let (turns, reason) = if self.output_turn_due() {
            (&mut self.output_turns, ReadyReason::OUTPUT)
        } else if self.credit_turn_due() {
            (&mut self.credit_turns, ReadyReason::FLOW)
        } else {
            return;
        };
        let reference = turns.pop().expect("due waiter");
        let stream = self.streams.get_mut(reference).expect("open waiter");
        if reason == ReadyReason::OUTPUT {
            stream.waiting_output = false;
        } else {
            stream.waiting_credit = false;
        }
        stream.turn = true;
        self.streams.notify_first(reference, reason);
    }

    pub(super) fn leave_turns(&mut self, reference: StreamRef) {
        self.output_turns.remove(reference);
        self.credit_turns.remove(reference);
    }
}
