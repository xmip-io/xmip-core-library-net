//! One HTTP request, whichever version carried it: its method, its path
//! and query, its headers and its body.

use codec::percent::encode_pairs;

use super::find;
use crate::NetError;

/// One request, as the asking side builds it and the answering side reads
/// it. `Host` is one of its headers, written as it is given: a signature
/// that covers it signs what travels.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Request {
    pub method: String,
    /// The path as it travels: percent-encoded, opening with `/`.
    pub path: String,
    /// The query as names and values, before encoding.
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    /// `method` on `path`, no query, no headers, no body.
    #[must_use]
    pub fn new(method: &str, path: impl Into<String>) -> Self {
        Self {
            method: method.to_string(),
            path: path.into(),
            ..Self::default()
        }
    }

    /// With one more query parameter.
    #[must_use]
    pub fn query(mut self, name: &str, value: &str) -> Self {
        self.query.push((name.to_string(), value.to_string()));
        self
    }

    /// With one more header.
    #[must_use]
    pub fn header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    /// With `bytes` as the body.
    #[must_use]
    pub fn body(mut self, bytes: &[u8]) -> Self {
        self.body = bytes.to_vec();
        self
    }

    /// One header's value, however it was capitalized.
    #[must_use]
    pub fn header_value(&self, name: &str) -> Option<&str> {
        find(&self.headers, name)
    }

    /// Whether the request says `option` of its connection: `Connection` is
    /// a list of tokens in any case (RFC 9110 section 7.6.1).
    #[must_use]
    pub fn says(&self, option: &str) -> bool {
        super::says(&self.headers, option)
    }

    /// One query parameter's value.
    #[must_use]
    pub fn query_value(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(candidate, _)| candidate == name)
            .map(|(_, value)| value.as_str())
    }

    /// The body's length as a `Content-Length` and a signature state it.
    /// Written here once: until 2026-12-09 the aws and http transports each
    /// took it through `try_from(..).unwrap_or(u64::MAX)`.
    ///
    /// # Errors
    ///
    /// Where the length does not fit a `u64`, which no target Xmip builds
    /// for reaches.
    pub fn length(&self) -> Result<u64, NetError> {
        let Ok(length) = u64::try_from(self.body.len()) else {
            return Err(NetError::new(format!(
                "a body of {} bytes is over what a Content-Length states",
                self.body.len()
            )));
        };
        Ok(length)
    }

    /// The request target as the request line carries it: the path, and the
    /// query encoded and joined.
    #[must_use]
    pub fn target(&self) -> String {
        if self.query.is_empty() {
            return self.path.clone();
        }
        format!("{}?{}", self.path, encode_pairs(&self.query))
    }
}
