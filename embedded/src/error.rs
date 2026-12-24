//! Ana kütüphanedeki `error`'ın dosya sistemi olmayan hâli.
use alloc::string::String;
use core::fmt;

#[derive(Debug)]
pub enum Error {
    Crypto(String),
    Format(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Crypto(m) => write!(f, "Crypto error: {m}"),
            Error::Format(m) => write!(f, "Format error: {m}"),
        }
    }
}

impl core::error::Error for Error {}

pub type Result<T> = core::result::Result<T, Error>;
