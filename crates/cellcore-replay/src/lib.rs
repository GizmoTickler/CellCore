//! Host-only deterministic replay, holdout capacity scoring, and diagnosis
//! verification sharing pure state machines from `cellcore-model`.
#![forbid(unsafe_code)]

pub mod diagnose;
pub mod replay;
pub mod score;
