//! Checked HTTP/2 flow windows (RFC 9113 sections 5.2 and 6.9).
//!
//! DATA payloads include padding in this accounting. Application content
//! credit, reset reclamation and memory grants belong to the connection.

use std::fmt;

/// Both directions of the connection and every new stream start here.
/// SETTINGS changes only stream windows (RFC 9113 section 6.9.2).
pub const INITIAL_WINDOW_SIZE: u32 = 65_535;
/// RFC 9113 section 6.9.1: no advertised window may exceed 31 bits.
pub const MAX_WINDOW_SIZE: u32 = i32::MAX as u32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FlowError {
    Overflow,
    Exhausted,
    InvalidIncrement,
    OverRelease,
    InvalidInitial,
}

impl fmt::Display for FlowError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Overflow => "HTTP/2 flow window overflow",
            Self::Exhausted => "HTTP/2 flow window exhausted",
            Self::InvalidIncrement => "invalid HTTP/2 window increment",
            Self::OverRelease => "HTTP/2 credit released more than once",
            Self::InvalidInitial => "invalid initial HTTP/2 receive window",
        })
    }
}

impl std::error::Error for FlowError {}

/// Peer-granted send credit. An INITIAL_WINDOW_SIZE reduction can make a
/// stream's credit negative; a connection window is never adjusted by a
/// setting. A large available window does not reserve output or memory.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SendWindow {
    remaining: i32,
}

impl Default for SendWindow {
    fn default() -> Self {
        Self::new(INITIAL_WINDOW_SIZE as i32)
    }
}

impl SendWindow {
    pub const fn new(initial: i32) -> Self {
        Self { remaining: initial }
    }

    pub const fn remaining(self) -> i32 {
        self.remaining
    }

    pub const fn available(self) -> usize {
        if self.remaining > 0 {
            self.remaining as usize
        } else {
            0
        }
    }

    /// Debit only DATA accepted by the output queue. An empty END_STREAM
    /// remains legal even with zero or negative credit.
    pub fn consume(&mut self, count: usize) -> Result<(), FlowError> {
        if count > self.available() {
            return Err(FlowError::Exhausted);
        }
        self.remaining -= count as i32;
        Ok(())
    }

    pub fn increase(&mut self, increment: u32) -> Result<(), FlowError> {
        if increment == 0 || increment > MAX_WINDOW_SIZE {
            return Err(FlowError::InvalidIncrement);
        }
        self.adjust(i64::from(increment))
    }

    /// Apply one ordered INITIAL_WINDOW_SIZE difference. Errors leave
    /// the old value intact. A settings overflow is a connection error.
    pub fn adjust(&mut self, delta: i64) -> Result<(), FlowError> {
        let remaining = i64::from(self.remaining)
            .checked_add(delta)
            .and_then(|value| i32::try_from(value).ok())
            .ok_or(FlowError::Overflow)?;
        self.remaining = remaining;
        Ok(())
    }
}

/// Locally advertised receive credit and its unsent returns.
///
/// `remaining + outstanding + pending` equals the local window: its initial
/// size and what [`Self::grow`] added.
/// A release moves bytes from outstanding to pending, without enlarging
/// the peer's window until WINDOW_UPDATE is atomically queued and
/// [`Self::take_update`] called. A closed stream's instance is discarded;
/// reset recovery returns only the corresponding connection credit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiveWindow {
    remaining: i32,
    outstanding: u32,
    pending: u32,
    /// The window grew and the peer does not know yet.
    grown: bool,
}

impl Default for ReceiveWindow {
    fn default() -> Self {
        Self {
            remaining: INITIAL_WINDOW_SIZE as i32,
            outstanding: 0,
            pending: 0,
            grown: false,
        }
    }
}

impl ReceiveWindow {
    /// Construct an already advertised window. For a larger connection
    /// target, queue its initial WINDOW_UPDATE after the first SETTINGS.
    pub fn new(initial: u32) -> Result<Self, FlowError> {
        let remaining = i32::try_from(initial).map_err(|_| FlowError::InvalidInitial)?;
        Ok(Self {
            remaining,
            outstanding: 0,
            pending: 0,
            grown: false,
        })
    }

    pub const fn remaining(self) -> i32 {
        self.remaining
    }
    pub const fn outstanding(self) -> u32 {
        self.outstanding
    }
    pub const fn pending(self) -> u32 {
        self.pending
    }

    /// Charge the entire DATA payload exactly once, including padding.
    /// Connection credit is charged even for discarded DATA.
    pub fn consume(&mut self, count: usize) -> Result<(), FlowError> {
        if count > self.remaining as usize {
            return Err(FlowError::Exhausted);
        }
        self.remaining -= count as i32;
        self.outstanding += count as u32;
        Ok(())
    }

    /// Return content or padding, rejecting duplicate/excess releases
    /// without mutation. This does not advertise new peer credit yet.
    pub fn release(&mut self, count: usize) -> Result<(), FlowError> {
        let count = u32::try_from(count).map_err(|_| FlowError::OverRelease)?;
        if count > self.outstanding {
            return Err(FlowError::OverRelease);
        }
        self.outstanding -= count;
        self.pending += count;
        Ok(())
    }

    /// Enlarge the window by `count`, or leave it as it is if it would pass
    /// the protocol's maximum. The peer learns of it at once: it may be all
    /// that a request still needs.
    pub fn grow(&mut self, count: u32) -> Result<(), FlowError> {
        let window =
            i64::from(self.remaining) + i64::from(self.outstanding) + i64::from(self.pending);
        if window + i64::from(count) > i64::from(MAX_WINDOW_SIZE) {
            return Err(FlowError::Overflow);
        }
        self.pending += count;
        // There is no WINDOW_UPDATE of zero (RFC 9113 section 6.9).
        self.grown |= count != 0;
        Ok(())
    }

    /// Batch against half the current window, rather than half a fixed
    /// target, so one uploader progresses while other streams hold credit.
    pub const fn update_due(self) -> bool {
        self.grown || self.pending != 0 && self.pending >= self.remaining as u32 / 2
    }

    /// Commit pending credit once its WINDOW_UPDATE has reserved output
    /// space. The caller may force a flush regardless of `update_due`.
    pub fn take_update(&mut self) -> u32 {
        let increment = self.pending;
        // The conserved sum ensures this quantity fits i32.
        self.remaining += increment as i32;
        self.pending = 0;
        self.grown = false;
        increment
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negative_send_credit_survives_settings_reduction_and_updates() {
        let mut stream = SendWindow::new(60_000);
        stream.consume(60_000).unwrap();
        stream.adjust(16_000 - 60_000).unwrap();
        assert_eq!(stream.remaining(), -44_000);
        assert_eq!(stream.available(), 0);
        assert_eq!(stream.consume(1), Err(FlowError::Exhausted));
        assert_eq!(stream.consume(0), Ok(()));
        stream.increase(44_000).unwrap();
        assert_eq!(stream.available(), 0);
        stream.increase(1).unwrap();
        stream.consume(1).unwrap();
        assert_eq!(stream.remaining(), 0);
    }

    #[test]
    fn sender_boundaries_are_checked_without_mutation_on_error() {
        let mut window = SendWindow::new(i32::MAX);
        assert_eq!(window.increase(0), Err(FlowError::InvalidIncrement));
        assert_eq!(
            window.increase(0x8000_0000),
            Err(FlowError::InvalidIncrement)
        );
        assert_eq!(window.increase(1), Err(FlowError::Overflow));
        assert_eq!(window.adjust(i64::MAX), Err(FlowError::Overflow));
        assert_eq!(window.remaining(), i32::MAX);
        window.consume(i32::MAX as usize).unwrap();
        assert_eq!(window.consume(usize::MAX), Err(FlowError::Exhausted));
        assert_eq!(window.remaining(), 0);
        window.adjust(-i64::from(i32::MAX)).unwrap();
        assert_eq!(window.adjust(i64::MIN), Err(FlowError::Overflow));
        assert_eq!(window.remaining(), -i32::MAX);
        window.increase(i32::MAX as u32).unwrap();
        assert_eq!(window.remaining(), 0);
    }

    #[test]
    fn a_window_that_grows_by_nothing_has_no_update() {
        let mut window = ReceiveWindow::new(10).unwrap();
        window.grow(0).unwrap();
        assert!(!window.update_due());
        window.grow(1).unwrap();
        assert!(window.update_due());
        assert_eq!(window.take_update(), 1);
    }

    #[test]
    fn padding_and_content_return_once_and_only_after_commit() {
        let mut window = ReceiveWindow::new(100).unwrap();
        // One pad-length octet, nine padding octets, twenty content.
        window.consume(30).unwrap();
        window.release(10).unwrap();
        assert_eq!(
            (window.remaining(), window.outstanding(), window.pending()),
            (70, 20, 10)
        );
        assert!(!window.update_due());
        window.release(20).unwrap();
        assert_eq!(window.release(1), Err(FlowError::OverRelease));
        assert_eq!(window.release(usize::MAX), Err(FlowError::OverRelease));
        assert_eq!(
            (window.remaining(), window.outstanding(), window.pending()),
            (70, 0, 30)
        );
        assert_eq!(window.take_update(), 30);
        assert_eq!(
            (window.remaining(), window.outstanding(), window.pending()),
            (100, 0, 0)
        );
        assert_eq!(window.take_update(), 0);
        assert_eq!(window.consume(101), Err(FlowError::Exhausted));
    }

    #[test]
    fn one_uploader_progresses_while_127_streams_hold_their_credit() {
        let target = INITIAL_WINDOW_SIZE.checked_mul(128).unwrap();
        let mut connection = ReceiveWindow::new(target).unwrap();
        connection
            .consume(INITIAL_WINDOW_SIZE as usize * 127)
            .unwrap();
        let mut uploader = ReceiveWindow::default();
        for _ in 0..1024 {
            let count = INITIAL_WINDOW_SIZE as usize;
            connection.consume(count).unwrap();
            uploader.consume(count).unwrap();
            connection.release(count).unwrap();
            uploader.release(count).unwrap();
            assert!(connection.update_due());
            assert!(uploader.update_due());
            assert_eq!(connection.take_update(), INITIAL_WINDOW_SIZE);
            assert_eq!(uploader.take_update(), INITIAL_WINDOW_SIZE);
        }
        assert_eq!(connection.remaining(), INITIAL_WINDOW_SIZE as i32);
        assert_eq!(connection.outstanding(), INITIAL_WINDOW_SIZE * 127);
    }

    #[test]
    fn zero_and_maximum_receive_windows_conserve_credit() {
        assert_eq!(
            ReceiveWindow::new(0x8000_0000),
            Err(FlowError::InvalidInitial)
        );
        for initial in [0, 1, INITIAL_WINDOW_SIZE, i32::MAX as u32] {
            let mut window = ReceiveWindow::new(initial).unwrap();
            window.consume(initial as usize).unwrap();
            assert_eq!(window.consume(1), Err(FlowError::Exhausted));
            window.release(initial as usize).unwrap();
            assert_eq!(window.update_due(), initial != 0);
            assert_eq!(window.take_update(), initial);
            assert_eq!(window.remaining(), initial as i32);
            assert_eq!(window.pending(), 0);
            assert_eq!(window.outstanding(), 0);
        }
    }
}

#[cfg(test)]
mod fairness_tests {
    use super::*;

    #[test]
    fn one_uploader_progresses_while_127_streams_hold_their_receive_windows() {
        const STREAMS: u32 = 128;
        let target = STREAMS * INITIAL_WINDOW_SIZE;
        let mut connection = ReceiveWindow::new(target).unwrap();
        connection
            .consume(((STREAMS - 1) * INITIAL_WINDOW_SIZE) as usize)
            .unwrap();
        let held = connection.outstanding();
        let mut active = ReceiveWindow::default();
        for _ in 0..256 {
            const CONTENT: usize = 32_768;
            active.consume(CONTENT).unwrap();
            connection.consume(CONTENT).unwrap();
            active.release(CONTENT).unwrap();
            connection.release(CONTENT).unwrap();
            assert!(active.update_due());
            assert!(
                connection.update_due(),
                "a target/2 threshold would stall here"
            );
            assert_eq!(active.take_update(), CONTENT as u32);
            assert_eq!(connection.take_update(), CONTENT as u32);
            assert_eq!(connection.outstanding(), held);
            assert_eq!(active.remaining(), INITIAL_WINDOW_SIZE as i32);
            assert_eq!(connection.remaining(), INITIAL_WINDOW_SIZE as i32);
        }
    }

    #[test]
    fn receive_accounting_matches_an_independent_conserved_sum_model() {
        let mut window = ReceiveWindow::new(MAX_WINDOW_SIZE).unwrap();
        let mut model_remaining = u64::from(MAX_WINDOW_SIZE);
        let mut model_outstanding = 0u64;
        let mut model_pending = 0u64;
        let mut random = 0x6874_7470_3266_6c6fu64;
        for _ in 0..20_000 {
            random ^= random << 13;
            random ^= random >> 7;
            random ^= random << 17;
            let count = (random >> 8) as usize % 65_536;
            match random % 3 {
                0 => {
                    let before = window;
                    let result = window.consume(count);
                    if count as u64 > model_remaining {
                        assert_eq!(result, Err(FlowError::Exhausted));
                        assert_eq!(window, before);
                    } else {
                        result.unwrap();
                        model_remaining -= count as u64;
                        model_outstanding += count as u64;
                    }
                }
                1 => {
                    let before = window;
                    let result = window.release(count);
                    if count as u64 > model_outstanding {
                        assert_eq!(result, Err(FlowError::OverRelease));
                        assert_eq!(window, before);
                    } else {
                        result.unwrap();
                        model_outstanding -= count as u64;
                        model_pending += count as u64;
                    }
                }
                _ => {
                    assert_eq!(u64::from(window.take_update()), model_pending);
                    model_remaining += model_pending;
                    model_pending = 0;
                }
            }
            assert_eq!(window.remaining() as u64, model_remaining);
            assert_eq!(u64::from(window.outstanding()), model_outstanding);
            assert_eq!(u64::from(window.pending()), model_pending);
            assert_eq!(
                model_remaining + model_outstanding + model_pending,
                u64::from(MAX_WINDOW_SIZE)
            );
        }
    }
}
