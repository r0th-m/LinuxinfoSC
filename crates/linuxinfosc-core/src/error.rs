use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollectError {
    pub reason_code: String,
    pub category: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errno: Option<i32>,
}

impl CollectError {
    pub fn new(reason: &str, category: &str, msg: impl Into<String>) -> Self {
        Self { reason_code: reason.to_string(), category: category.to_string(), message: msg.into(), errno: None }
    }

    pub fn io(context: &str, e: &std::io::Error) -> Self {
        let errno = e.raw_os_error();
        let (reason, category) = match errno {
            Some(13) | Some(1) => ("PRIVILEGE", "PRIVILEGE"),
            _ => ("FILESYSTEM", "FILESYSTEM"),
        };
        Self {
            reason_code: reason.to_string(),
            category: category.to_string(),
            message: format!("{context}: {e}"),
            errno,
        }
    }

    pub fn timeout(msg: impl Into<String>) -> Self {
        Self::new("TIMEOUT", "TIMEOUT", msg)
    }

    pub fn cancelled() -> Self {
        Self::new("CANCELLED", "CANCELLED", "cancelled")
    }
}

impl fmt::Display for CollectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(errno) = self.errno {
            write!(f, "[{}] {} (errno={})", self.reason_code, self.message, errno)
        } else {
            write!(f, "[{}] {}", self.reason_code, self.message)
        }
    }
}

impl std::error::Error for CollectError {}

impl From<std::io::Error> for CollectError {
    fn from(e: std::io::Error) -> Self {
        Self::io("io", &e)
    }
}

impl From<serde_json::Error> for CollectError {
    fn from(e: serde_json::Error) -> Self {
        Self::new("SCHEMA", "SCHEMA", e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, CollectError>;
