//! RFC 9113 section 7 error codes and local API failures.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum ErrorCode {
    NoError = 0,
    ProtocolError = 1,
    InternalError = 2,
    FlowControlError = 3,
    SettingsTimeout = 4,
    StreamClosed = 5,
    FrameSizeError = 6,
    RefusedStream = 7,
    Cancel = 8,
    CompressionError = 9,
    ConnectError = 10,
    EnhanceYourCalm = 11,
    InadequateSecurity = 12,
    Http11Required = 13,
}

/// A connection error; stream errors are sent on the wire without ending
/// the connection. Debug text is static and never echoes peer bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConnectionError {
    pub code: ErrorCode,
    pub reason: &'static str,
}

impl ConnectionError {
    pub(crate) const fn new(code: ErrorCode, reason: &'static str) -> Self {
        Self { code, reason }
    }
}

impl std::fmt::Display for ConnectionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.code, self.reason)
    }
}

impl std::error::Error for ConnectionError {}

/// Caller contract violations never become peer protocol errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApiError {
    StaleStream,
    WrongConnection,
    WorkNotLeased,
    OverRelease,
    InvalidBatch,
    InvalidDrain,
    InvalidState,
    InvalidFields,
}
