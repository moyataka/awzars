//! AWS authentication module

pub mod arn;
pub mod read_only;

pub mod session_policy;
pub mod sts;
#[cfg(test)]
pub(crate) mod test_support;
