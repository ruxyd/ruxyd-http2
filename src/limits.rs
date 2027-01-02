//! Validated memory and work limits. Transport adapters use these values
//! rather than deriving different bounds in individual drivers.

use crate::frame::{DEFAULT_MAX_FRAME_SIZE, HEADER_LEN};

/// Input an adapter keeps unparsed. One receive call parses no more, so
/// reading further ahead would only occupy memory.
pub const INPUT_LIMIT: usize = DEFAULT_POLL_BYTES;
/// The largest frame a peer may send (SETTINGS_MAX_FRAME_SIZE). Many clients
/// send content with one system call per frame: with 256 KiB instead of the
/// initial 16 KiB, a server spends about a quarter less CPU time on their
/// uploads. More than that saves nothing further, and other streams of the
/// peer wait for the end of a frame. Payload is passed on as it arrives, so
/// a larger frame takes no more memory.
pub const MAX_RECEIVED_FRAME: usize = 256 * 1024;
/// Output a connection keeps unsent.
pub const OUTPUT_LIMIT: usize = 256 * 1024;
/// Keeps ACK/RST/GOAWAY traffic possible while application output is full.
pub const CONTROL_OUTPUT_RESERVE: usize = 4 * 1024;
/// Bounds tiny-frame descriptors, including batches handed to a driver.
pub const MAX_QUEUED_OUTPUT_FRAMES: usize = 1024;
/// The byte reserve alone cannot protect against zero-payload frame floods.
pub const CONTROL_FRAME_RESERVE: usize = CONTROL_OUTPUT_RESERVE / HEADER_LEN;
/// Output room at which a stream blocked by a full queue is visited again.
/// It then queues a useful piece instead of every blocked stream being woken
/// for each small drain.
pub const OUTPUT_RESUME_ROOM: usize = OUTPUT_LIMIT / 4;
/// An independent bound on file/exchange reads in flight and ready buffers.
pub const READ_AHEAD_LIMIT: usize = 256 * 1024;
/// Shared RFC expectation with HTTP/3: frames without progress. A request that
/// begins or ends clears the count; content takes off as many as it has octets,
/// so that one octet in between does not pay for a thousand frames.
pub const MAX_NO_PROGRESS_FRAMES: usize = 1024;
/// A peer returns each received DATA frame's credit with at most one stream
/// and one connection WINDOW_UPDATE. Late returns after the final DATA of a
/// download are therefore expected and are not no-progress frames.
pub const CREDIT_RETURNS_PER_DATA: usize = 2;
/// Bounded memory of stream IDs the peer skipped (RFC 9113 section 5.1.1).
/// Above it the oldest ranges are joined, over the streams between them.
pub const SKIPPED_ID_RANGES: usize = 32;
/// Pseudo-fields and individual Cookie lines count before normalization.
pub const MAX_REQUEST_FIELDS: usize = 128;
pub const DEFAULT_FIELD_SECTION: usize = 64 * 1024;
pub const MAX_FIELD_SECTION: usize = 2 * 1024 * 1024;
pub const DEFAULT_CONCURRENT_STREAMS: usize = 128;
pub const MAX_CONCURRENT_STREAMS: usize = 4096;
/// Fixed-size budgets also bound one frame's work, independently of R4.
pub const DEFAULT_POLL_BYTES: usize = 64 * 1024;
pub const DEFAULT_POLL_FRAMES: usize = 128;
pub const DEFAULT_POLL_OPERATIONS: usize = 8192;
/// The largest single HPACK step: an indexed name of nearly the whole table
/// is copied twice. A smaller fresh budget would never consume that octet.
const MAX_HPACK_STEP: usize =
    1 + 2 * (crate::settings::DEFAULT_HEADER_TABLE_SIZE as usize - crate::hpack::FIELD_OVERHEAD);
const _: () = assert!(DEFAULT_POLL_OPERATIONS >= MAX_HPACK_STEP);
/// Local malformed-stream resets are independent of peer rapid-reset R3.
pub const MAX_LOCAL_ERROR_RESETS: usize = 1024;
#[deprecated(note = "the engine keeps no history of resets")]
pub const RESET_HISTORY_LIMIT: usize = 32;
#[deprecated(note = "the engine keeps no history of resets")]
pub const RESET_HISTORY_LIFETIME: std::time::Duration = std::time::Duration::from_secs(1);
/// How long a drain waits for the ACK of its PING. It is there to let one
/// round trip pass, and a peer that sleeps must not hold up a shutdown.
pub const DRAIN_ACK_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigError(pub &'static str);

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for ConfigError {}

/// Request decoding and response production limits are deliberately separate.
/// Constructing a connection validates all public fields before allocating.
#[derive(Clone, Debug)]
pub struct Config {
    pub max_concurrent_streams: usize,
    /// Content of one request that the peer may send before the host releases
    /// any (SETTINGS_INITIAL_WINDOW_SIZE); a host may enlarge it for a stream
    /// ([`crate::Connection::grow_receive_window`]). At least the protocol's
    /// initial 65,535 bytes, which a peer may use before it has the setting.
    /// The connection's own window is the largest there is: what is received
    /// is bounded by the streams.
    pub stream_window: u32,
    /// Optional request admission ceiling; None preserves the static benchmark policy.
    pub request_limit: Option<u64>,
    pub max_field_section: usize,
    pub max_request_fields: usize,
    pub max_send_fields: usize,
    pub max_send_section: usize,
    pub header_timeout: std::time::Duration,
    pub send_timeout: std::time::Duration,
    /// Also accept in `:path` what RFC 3986 excludes but browsers send as it
    /// is (the WHATWG URL standard does not escape it): `[`, `]`, `^` and `|`,
    /// and in the query also `\\`, `` ` ``, `{`, `}` and a `%` without two hex
    /// digits. When `false`, the default, such a request is malformed.
    pub browser_targets: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            max_concurrent_streams: DEFAULT_CONCURRENT_STREAMS,
            stream_window: crate::flow::INITIAL_WINDOW_SIZE,
            request_limit: None,
            max_field_section: DEFAULT_FIELD_SECTION,
            max_request_fields: MAX_REQUEST_FIELDS,
            // Host conversion includes its separately defined added-field budget.
            max_send_fields: MAX_REQUEST_FIELDS,
            max_send_section: DEFAULT_FIELD_SECTION,
            header_timeout: std::time::Duration::from_secs(15),
            send_timeout: std::time::Duration::from_secs(30),
            browser_targets: false,
        }
    }
}

impl Config {
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.request_limit == Some(0) {
            return Err(ConfigError("request limit must be nonzero"));
        }
        if !(1..=MAX_CONCURRENT_STREAMS).contains(&self.max_concurrent_streams) {
            return Err(ConfigError("concurrent streams outside 1..=4096"));
        }
        if !(1..=MAX_FIELD_SECTION).contains(&self.max_field_section) {
            return Err(ConfigError("request section outside 1..=2MiB"));
        }
        if !(1..=MAX_REQUEST_FIELDS).contains(&self.max_request_fields) {
            return Err(ConfigError("request field count outside 1..=128"));
        }
        if self.max_send_fields == 0 || self.max_send_section == 0 {
            return Err(ConfigError("response limits must be nonzero"));
        }
        let frames = self.max_send_section.div_ceil(DEFAULT_MAX_FRAME_SIZE);
        let total = frames
            .checked_mul(HEADER_LEN)
            .and_then(|overhead| self.max_send_section.checked_add(overhead))
            .ok_or(ConfigError("response section size overflow"))?;
        if total > OUTPUT_LIMIT - CONTROL_OUTPUT_RESERVE
            || frames > MAX_QUEUED_OUTPUT_FRAMES - CONTROL_FRAME_RESERVE
        {
            return Err(ConfigError(
                "response section cannot fit atomically in output",
            ));
        }
        if self.header_timeout.is_zero()
            || self.send_timeout.is_zero()
            || self.header_timeout == std::time::Duration::MAX
            || self.send_timeout == std::time::Duration::MAX
        {
            return Err(ConfigError("protocol timeouts must be finite and nonzero"));
        }
        if !(crate::flow::INITIAL_WINDOW_SIZE..=crate::flow::MAX_WINDOW_SIZE)
            .contains(&self.stream_window)
        {
            return Err(ConfigError("stream window outside 65535..=2^31-1"));
        }
        self.encoded_section_limit()?;
        Ok(())
    }

    pub(crate) fn continuation_limit(&self) -> usize {
        let n = (self.max_field_section / DEFAULT_MAX_FRAME_SIZE).max(1);
        5.max(n + n / 4)
    }

    pub(crate) fn encoded_section_limit(&self) -> Result<usize, ConfigError> {
        self.continuation_limit()
            .checked_add(2)
            .and_then(|n| n.checked_mul(DEFAULT_MAX_FRAME_SIZE))
            .ok_or(ConfigError("encoded request section limit overflow"))
    }
}

/// A receive call is resumable at byte, frame and inner-operation boundaries.
#[derive(Clone, Copy, Debug)]
pub struct Budget {
    pub bytes: usize,
    pub frames: usize,
    pub operations: usize,
}

impl Default for Budget {
    fn default() -> Self {
        Self {
            bytes: DEFAULT_POLL_BYTES,
            frames: DEFAULT_POLL_FRAMES,
            operations: DEFAULT_POLL_OPERATIONS,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_boundary_configurations_are_checked() {
        let mut config = Config::default();
        assert_eq!(config.validate(), Ok(()));
        config.max_concurrent_streams = MAX_CONCURRENT_STREAMS;
        config.max_field_section = MAX_FIELD_SECTION;
        assert_eq!(config.validate(), Ok(()));
        config.max_send_section = OUTPUT_LIMIT - CONTROL_OUTPUT_RESERVE;
        assert!(config.validate().is_err());
        config.max_send_section = usize::MAX;
        assert!(config.validate().is_err());
        config = Config::default();
        config.max_concurrent_streams = 0;
        assert!(config.validate().is_err());
        config.max_concurrent_streams = MAX_CONCURRENT_STREAMS + 1;
        assert!(config.validate().is_err());
        for (window, valid) in [
            (crate::flow::INITIAL_WINDOW_SIZE - 1, false),
            (crate::flow::INITIAL_WINDOW_SIZE, true),
            (crate::flow::MAX_WINDOW_SIZE, true),
            (crate::flow::MAX_WINDOW_SIZE + 1, false),
        ] {
            config = Config {
                stream_window: window,
                ..Config::default()
            };
            assert_eq!(config.validate().is_ok(), valid, "{window}");
        }
    }

    /// Every limit that the design and the configuration reference state.
    #[test]
    fn limits_have_their_documented_values() {
        assert_eq!(
            (INPUT_LIMIT, OUTPUT_LIMIT, READ_AHEAD_LIMIT),
            (65_536, 262_144, 262_144)
        );
        assert_eq!((CONTROL_OUTPUT_RESERVE, CONTROL_FRAME_RESERVE), (4096, 455));
        assert_eq!(OUTPUT_RESUME_ROOM, 65_536);
        assert_eq!(
            (DEFAULT_FIELD_SECTION, MAX_FIELD_SECTION),
            (65_536, 2_097_152)
        );
        assert_eq!((DEFAULT_POLL_BYTES, MAX_HPACK_STEP), (65_536, 8129));
    }

    #[test]
    fn a_response_section_must_fit_the_output_with_its_frame_headers() {
        let fits = |max_send_section| {
            let config = Config {
                max_send_section,
                ..Config::default()
            };
            config.validate().is_ok()
        };
        // 258,048 octets of output room take 16 frames of overhead.
        assert!(fits(258_048 - 16 * HEADER_LEN));
        assert!(!fits(258_048 - 16 * HEADER_LEN + 1));
        assert!(!fits(0));
    }

    #[test]
    fn each_unusable_value_is_refused_alone() {
        use std::time::Duration;
        let refused = |change: fn(&mut Config)| {
            let mut config = Config::default();
            change(&mut config);
            config.validate().is_err()
        };
        assert!(refused(|c| c.request_limit = Some(0)));
        assert!(refused(|c| c.max_send_fields = 0));
        assert!(refused(|c| c.max_request_fields = 0));
        assert!(refused(|c| c.max_request_fields = MAX_REQUEST_FIELDS + 1));
        assert!(refused(|c| c.max_field_section = MAX_FIELD_SECTION + 1));
        assert!(refused(|c| c.header_timeout = Duration::ZERO));
        assert!(refused(|c| c.header_timeout = Duration::MAX));
        assert!(refused(|c| c.send_timeout = Duration::ZERO));
        assert!(refused(|c| c.send_timeout = Duration::MAX));
    }

    #[test]
    fn continuations_grow_with_the_section_limit() {
        for (section, frames) in [
            (1, 5),
            (65_536, 5),
            (128 * 1024, 10),
            (MAX_FIELD_SECTION, 160),
        ] {
            let config = Config {
                max_field_section: section,
                ..Config::default()
            };
            assert_eq!(config.continuation_limit(), frames);
        }
    }
}
