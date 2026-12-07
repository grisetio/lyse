#![forbid(unsafe_code)]

//! Deterministic canonical event log encoding for `claims.db` (`event` table, INV-DB-4).
//!
//! Each event hash is defined as:
//! `event_hash = SHA-256(prev_hash || canonical(event))`
//! with genesis `prev_hash = [0u8; 32]`.

use core::fmt;

use lyse_proto::attest::{CheckMode, FailFeedback, ObservableKind};
use lyse_proto::claim::{
    ClaimTier, ClaimValue, ConstClaimValue, DomainParamType, ImplClaimValue, InputParamDomain,
    MAX_BOUNDARY_VALUES, MAX_CONST_BYTES, MAX_IMPL_SOURCE_BYTES, MAX_INPUT_PARAMS, MAX_NAME_BYTES,
    MAX_NOTE_BYTES, MAX_SIG_BYTES, MAX_STUB_ENTRIES, MAX_TYPE_BYTES, NoteClaimValue, NoteTag,
    StubBehavior, StubEntry, StubTarget,
};
use lyse_proto::hash::Sha256Hasher;
use lyse_proto::id::{BinarySha256, FnContentHash, FnHashAlg, FnId, Sha256, SliceId, SliceSha256};
use lyse_proto::wire::MechCheckResult;

/// Domain header embedded in every canonical event blob.
pub const EVENT_DOMAIN: &[u8] = b"lyse-event-v1";

/// Maximum label length for an enrolled human key.
pub const MAX_HUMAN_KEY_LABEL: usize = 64;

/// Maximum attestation payload bytes stored in an event.
pub const MAX_ATTESTATION_PAYLOAD_BYTES: usize = 16_384;

/// Errors returned while decoding canonical events or stored claim values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventError {
    InvalidDomain,
    UnexpectedEof,
    TrailingBytes,
    UnknownTag(u8),
    InvalidEnum,
    InvalidUtf8,
    InvalidClaim,
    SizeLimitExceeded,
}

impl fmt::Display for EventError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDomain => f.write_str("missing or invalid lyse-event-v1 domain header"),
            Self::UnexpectedEof => f.write_str("unexpected EOF in event payload"),
            Self::TrailingBytes => f.write_str("trailing bytes in event payload"),
            Self::UnknownTag(t) => write!(f, "unknown event tag: {t}"),
            Self::InvalidEnum => f.write_str("invalid enum discriminant in event payload"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 in event payload"),
            Self::InvalidClaim => f.write_str("stored claim failed INV-CLM-1 validation"),
            Self::SizeLimitExceeded => f.write_str("event field exceeds size limit"),
        }
    }
}

impl std::error::Error for EventError {}

/// Canonical append-only events recorded in `claims.db`'s `event` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustEvent {
    ClaimSubmitted {
        claim_id: u64,
        fn_id: FnId,
        slice_sha256: SliceSha256,
        base_rev: u64,
        rev: u64,
        idempotency_key: Sha256,
        value: ClaimValue,
        effective_tier: ClaimTier,
        contradicted: bool,
        mech_check: Option<MechCheckResult>,
        propose_human: bool,
        claim_hash: Sha256,
        origin_human: bool,
    },
    ClaimRetracted {
        claim_id: u64,
        by_human: bool,
    },
    HumanKeyEnrolled {
        key_id: [u8; 16],
        public_key: [u8; 32],
        label: String,
    },
    ProposalConfirmed {
        proposal_id: u64,
        source_claim_id: u64,
        new_claim_id: u64,
        new_rev: u64,
        claim_hash: Sha256,
        confirmed_by_key_id: Option<[u8; 16]>,
    },
    CheckRequested {
        nonce: [u8; 32],
        claim_id: u64,
        slice_sha256: SliceSha256,
        mode: CheckMode,
        requested_at_ms: u64,
    },
    CheckCompleted {
        attestation_id: u64,
        claim_id: u64,
        mode: CheckMode,
        nonce: [u8; 32],
        slice_sha256: SliceSha256,
        payload_bytes: Vec<u8>,
        signature: [u8; 64],
        fail_feedback: Option<FailFeedback>,
    },
    /// Wave 2 `fn_content_hash` claim transfer (§4.3).
    /// Records full provenance; `effective_tier` is structurally capped at `<= Evidenced`
    /// and zero attestations are ever copied.
    ClaimTransferred {
        new_claim_id: u64,
        src_claim_id: u64,
        src_slice_sha256: SliceSha256,
        src_entry_va: u64,
        dst_fn_id: FnId,
        dst_slice_sha256: SliceSha256,
        fn_content_hash: FnContentHash,
        rev: u64,
        idempotency_key: Sha256,
        value: ClaimValue,
        src_tier: ClaimTier,
        effective_tier: ClaimTier,
        claim_hash: Sha256,
    },
}

/// Compute `SHA-256(prev_hash || canonical_payload)` (INV-DB-4).
pub fn compute_event_hash(prev_hash: &[u8; 32], canonical_payload: &[u8]) -> Sha256 {
    let mut h = Sha256Hasher::new();
    h.update(prev_hash);
    h.update(canonical_payload);
    Sha256(h.finalize())
}

impl TrustEvent {
    /// Encode `(seq, event)` into its deterministic canonical byte sequence.
    pub fn encode_canonical(&self, seq: u64) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(EVENT_DOMAIN);
        out.extend_from_slice(&seq.to_le_bytes());

        match self {
            Self::ClaimSubmitted {
                claim_id,
                fn_id,
                slice_sha256,
                base_rev,
                rev,
                idempotency_key,
                value,
                effective_tier,
                contradicted,
                mech_check,
                propose_human,
                claim_hash,
                origin_human,
            } => {
                out.push(1);
                out.extend_from_slice(&claim_id.to_le_bytes());
                put_fn_id(&mut out, fn_id);
                out.extend_from_slice(slice_sha256.as_bytes());
                out.extend_from_slice(&base_rev.to_le_bytes());
                out.extend_from_slice(&rev.to_le_bytes());
                out.extend_from_slice(idempotency_key.as_bytes());
                let val_blob = encode_claim_value(value);
                put_len_bytes(&mut out, &val_blob);
                out.push(effective_tier.as_u8());
                out.push(u8::from(*contradicted));
                match mech_check {
                    Some(mc) => {
                        out.push(1);
                        out.push(u8::from(mc.passed));
                        out.extend_from_slice(&mc.reason_code.to_le_bytes());
                        out.extend_from_slice(&mc.checked_items.to_le_bytes());
                    }
                    None => out.push(0),
                }
                out.push(u8::from(*propose_human));
                out.extend_from_slice(claim_hash.as_bytes());
                out.push(u8::from(*origin_human));
            }
            Self::ClaimRetracted { claim_id, by_human } => {
                out.push(2);
                out.extend_from_slice(&claim_id.to_le_bytes());
                out.push(u8::from(*by_human));
            }
            Self::HumanKeyEnrolled {
                key_id,
                public_key,
                label,
            } => {
                out.push(3);
                out.extend_from_slice(key_id);
                out.extend_from_slice(public_key);
                put_len_bytes(&mut out, label.as_bytes());
            }
            Self::ProposalConfirmed {
                proposal_id,
                source_claim_id,
                new_claim_id,
                new_rev,
                claim_hash,
                confirmed_by_key_id,
            } => {
                out.push(4);
                out.extend_from_slice(&proposal_id.to_le_bytes());
                out.extend_from_slice(&source_claim_id.to_le_bytes());
                out.extend_from_slice(&new_claim_id.to_le_bytes());
                out.extend_from_slice(&new_rev.to_le_bytes());
                out.extend_from_slice(claim_hash.as_bytes());
                match confirmed_by_key_id {
                    Some(kid) => {
                        out.push(1);
                        out.extend_from_slice(kid);
                    }
                    None => out.push(0),
                }
            }
            Self::CheckRequested {
                nonce,
                claim_id,
                slice_sha256,
                mode,
                requested_at_ms,
            } => {
                out.push(5);
                out.extend_from_slice(nonce);
                out.extend_from_slice(&claim_id.to_le_bytes());
                out.extend_from_slice(slice_sha256.as_bytes());
                out.push(mode.as_u8());
                out.extend_from_slice(&requested_at_ms.to_le_bytes());
            }
            Self::CheckCompleted {
                attestation_id,
                claim_id,
                mode,
                nonce,
                slice_sha256,
                payload_bytes,
                signature,
                fail_feedback,
            } => {
                out.push(6);
                out.extend_from_slice(&attestation_id.to_le_bytes());
                out.extend_from_slice(&claim_id.to_le_bytes());
                out.push(mode.as_u8());
                out.extend_from_slice(nonce);
                out.extend_from_slice(slice_sha256.as_bytes());
                put_len_bytes(&mut out, payload_bytes);
                out.extend_from_slice(signature);
                match fail_feedback {
                    Some(fb) => {
                        out.push(1);
                        put_len_bytes(&mut out, &fb.diverging_input);
                        out.push(fb.observable.as_u8());
                        out.extend_from_slice(&fb.target_pc.to_le_bytes());
                    }
                    None => out.push(0),
                }
            }
            Self::ClaimTransferred {
                new_claim_id,
                src_claim_id,
                src_slice_sha256,
                src_entry_va,
                dst_fn_id,
                dst_slice_sha256,
                fn_content_hash,
                rev,
                idempotency_key,
                value,
                src_tier,
                effective_tier,
                claim_hash,
            } => {
                out.push(7);
                out.extend_from_slice(&new_claim_id.to_le_bytes());
                out.extend_from_slice(&src_claim_id.to_le_bytes());
                out.extend_from_slice(src_slice_sha256.as_bytes());
                out.extend_from_slice(&src_entry_va.to_le_bytes());
                put_fn_id(&mut out, dst_fn_id);
                out.extend_from_slice(dst_slice_sha256.as_bytes());
                out.push(fn_content_hash.alg as u8);
                out.extend_from_slice(fn_content_hash.hash.as_bytes());
                out.extend_from_slice(&rev.to_le_bytes());
                out.extend_from_slice(idempotency_key.as_bytes());
                let val_blob = encode_claim_value(value);
                put_len_bytes(&mut out, &val_blob);
                out.push(src_tier.as_u8());
                out.push(effective_tier.as_u8());
                out.extend_from_slice(claim_hash.as_bytes());
            }
        }
        out
    }

    /// Decode and validate a canonical event blob.
    pub fn decode_canonical(bytes: &[u8]) -> Result<(u64, Self), EventError> {
        let rest = bytes
            .strip_prefix(EVENT_DOMAIN)
            .ok_or(EventError::InvalidDomain)?;
        let mut r = Reader(rest);
        let seq = r.u64()?;
        let ev = match r.u8()? {
            1 => {
                let claim_id = r.u64()?;
                let fn_id = r.fn_id()?;
                let slice_sha256 = SliceSha256::from_bytes(r.fixed::<32>()?);
                let base_rev = r.u64()?;
                let rev = r.u64()?;
                let idempotency_key = Sha256::from_bytes(r.fixed::<32>()?);
                let val_bytes = r.len_bytes(MAX_IMPL_SOURCE_BYTES + 16_384)?;
                let value = decode_claim_value(val_bytes)?;
                let effective_tier = ClaimTier::from_u8(r.u8()?).ok_or(EventError::InvalidEnum)?;
                let contradicted = r.bool()?;
                let mech_check = if r.bool()? {
                    Some(MechCheckResult {
                        passed: r.bool()?,
                        reason_code: r.u16()?,
                        checked_items: r.u32()?,
                    })
                } else {
                    None
                };
                let propose_human = r.bool()?;
                let claim_hash = Sha256::from_bytes(r.fixed::<32>()?);
                let origin_human = r.bool()?;
                Self::ClaimSubmitted {
                    claim_id,
                    fn_id,
                    slice_sha256,
                    base_rev,
                    rev,
                    idempotency_key,
                    value,
                    effective_tier,
                    contradicted,
                    mech_check,
                    propose_human,
                    claim_hash,
                    origin_human,
                }
            }
            2 => Self::ClaimRetracted {
                claim_id: r.u64()?,
                by_human: r.bool()?,
            },
            3 => {
                let key_id = r.fixed::<16>()?;
                let public_key = r.fixed::<32>()?;
                let label_bytes = r.len_bytes(MAX_HUMAN_KEY_LABEL)?;
                let label = core::str::from_utf8(label_bytes)
                    .map_err(|_| EventError::InvalidUtf8)?
                    .to_string();
                Self::HumanKeyEnrolled {
                    key_id,
                    public_key,
                    label,
                }
            }
            4 => {
                let proposal_id = r.u64()?;
                let source_claim_id = r.u64()?;
                let new_claim_id = r.u64()?;
                let new_rev = r.u64()?;
                let claim_hash = Sha256::from_bytes(r.fixed::<32>()?);
                let confirmed_by_key_id = if r.bool()? {
                    Some(r.fixed::<16>()?)
                } else {
                    None
                };
                Self::ProposalConfirmed {
                    proposal_id,
                    source_claim_id,
                    new_claim_id,
                    new_rev,
                    claim_hash,
                    confirmed_by_key_id,
                }
            }
            5 => Self::CheckRequested {
                nonce: r.fixed::<32>()?,
                claim_id: r.u64()?,
                slice_sha256: SliceSha256::from_bytes(r.fixed::<32>()?),
                mode: CheckMode::from_u8(r.u8()?).ok_or(EventError::InvalidEnum)?,
                requested_at_ms: r.u64()?,
            },
            6 => {
                let attestation_id = r.u64()?;
                let claim_id = r.u64()?;
                let mode = CheckMode::from_u8(r.u8()?).ok_or(EventError::InvalidEnum)?;
                let nonce = r.fixed::<32>()?;
                let slice_sha256 = SliceSha256::from_bytes(r.fixed::<32>()?);
                let payload_bytes = r.len_bytes(MAX_ATTESTATION_PAYLOAD_BYTES)?.to_vec();
                let signature = r.fixed::<64>()?;
                let fail_feedback = if r.bool()? {
                    let diverging_input = r
                        .len_bytes(lyse_proto::attest::MAX_FAIL_INPUT_BYTES)?
                        .to_vec();
                    let observable =
                        ObservableKind::from_u8(r.u8()?).ok_or(EventError::InvalidEnum)?;
                    let target_pc = r.u64()?;
                    Some(FailFeedback {
                        diverging_input,
                        observable,
                        target_pc,
                    })
                } else {
                    None
                };
                Self::CheckCompleted {
                    attestation_id,
                    claim_id,
                    mode,
                    nonce,
                    slice_sha256,
                    payload_bytes,
                    signature,
                    fail_feedback,
                }
            }
            7 => {
                let new_claim_id = r.u64()?;
                let src_claim_id = r.u64()?;
                let src_slice_sha256 = SliceSha256::from_bytes(r.fixed::<32>()?);
                let src_entry_va = r.u64()?;
                let dst_fn_id = r.fn_id()?;
                let dst_slice_sha256 = SliceSha256::from_bytes(r.fixed::<32>()?);
                let alg = FnHashAlg::from_u8(r.u8()?).ok_or(EventError::InvalidEnum)?;
                let hash = Sha256::from_bytes(r.fixed::<32>()?);
                if alg != FnHashAlg::LyseFnHashV1 || hash == Sha256::ZERO {
                    return Err(EventError::InvalidClaim);
                }
                let fn_content_hash = FnContentHash { alg, hash };
                let rev = r.u64()?;
                let idempotency_key = Sha256::from_bytes(r.fixed::<32>()?);
                let val_bytes = r.len_bytes(MAX_IMPL_SOURCE_BYTES + 16_384)?;
                let value = decode_claim_value(val_bytes)?;
                let src_tier = ClaimTier::from_u8(r.u8()?).ok_or(EventError::InvalidEnum)?;
                let effective_tier = ClaimTier::from_u8(r.u8()?).ok_or(EventError::InvalidEnum)?;
                // §4.3 constraint 3: a transferred claim NEVER exceeds Evidenced.
                if !matches!(effective_tier, ClaimTier::Guess | ClaimTier::Evidenced) {
                    return Err(EventError::InvalidEnum);
                }
                let claim_hash = Sha256::from_bytes(r.fixed::<32>()?);
                Self::ClaimTransferred {
                    new_claim_id,
                    src_claim_id,
                    src_slice_sha256,
                    src_entry_va,
                    dst_fn_id,
                    dst_slice_sha256,
                    fn_content_hash,
                    rev,
                    idempotency_key,
                    value,
                    src_tier,
                    effective_tier,
                    claim_hash,
                }
            }
            t => return Err(EventError::UnknownTag(t)),
        };

        if !r.0.is_empty() {
            return Err(EventError::TrailingBytes);
        }
        Ok((seq, ev))
    }
}

/// Deterministic canonical binary serialization for [`ClaimValue`].
pub fn encode_claim_value(val: &ClaimValue) -> Vec<u8> {
    let mut out = Vec::with_capacity(128);
    match val {
        ClaimValue::Name(s) => {
            out.push(1);
            put_len_bytes(&mut out, s.as_bytes());
        }
        ClaimValue::Sig(s) => {
            out.push(2);
            put_len_bytes(&mut out, s.as_bytes());
        }
        ClaimValue::Type(s) => {
            out.push(3);
            put_len_bytes(&mut out, s.as_bytes());
        }
        ClaimValue::Const(c) => {
            out.push(4);
            out.extend_from_slice(&c.va.to_le_bytes());
            out.extend_from_slice(&c.len.to_le_bytes());
            put_len_bytes(&mut out, &c.bytes);
        }
        ClaimValue::Impl(imp) => {
            out.push(5);
            put_len_bytes(&mut out, imp.source.as_bytes());
            out.extend_from_slice(&(imp.stub_spec.len() as u32).to_le_bytes());
            for s in &imp.stub_spec {
                match s.target {
                    StubTarget::TargetVa(va) => {
                        out.push(1);
                        out.extend_from_slice(&va.to_le_bytes());
                    }
                    StubTarget::SafeToken(idx) => {
                        out.push(2);
                        out.extend_from_slice(&idx.to_le_bytes());
                    }
                }
                put_len_bytes(&mut out, s.candidate_name.as_bytes());
                out.push(s.arity);
                match s.behavior {
                    StubBehavior::ReturnConst(v) => {
                        out.push(1);
                        out.extend_from_slice(&v.to_le_bytes());
                    }
                    StubBehavior::ReturnArg(i) => {
                        out.push(2);
                        out.push(i);
                    }
                    StubBehavior::PureHash => out.push(3),
                    StubBehavior::Trap => out.push(4),
                }
            }
            out.extend_from_slice(&(imp.input_domain.len() as u32).to_le_bytes());
            for p in &imp.input_domain {
                out.push(p.param_index);
                out.push(p.param_type.as_u8());
                out.extend_from_slice(&p.min_val.to_le_bytes());
                out.extend_from_slice(&p.max_val.to_le_bytes());
                out.push(u8::from(p.allow_null));
                out.extend_from_slice(&(p.boundary_values.len() as u32).to_le_bytes());
                for &bv in &p.boundary_values {
                    out.extend_from_slice(&bv.to_le_bytes());
                }
            }
        }
        ClaimValue::Note(n) => {
            out.push(6);
            out.push(n.tag.as_u8());
            put_len_bytes(&mut out, n.text.as_bytes());
        }
    }
    out
}

/// Decode and validate a canonical [`ClaimValue`] binary blob.
pub fn decode_claim_value(bytes: &[u8]) -> Result<ClaimValue, EventError> {
    let mut r = Reader(bytes);
    let val = match r.u8()? {
        1 => {
            let s = core::str::from_utf8(r.len_bytes(MAX_NAME_BYTES)?)
                .map_err(|_| EventError::InvalidUtf8)?;
            ClaimValue::Name(s.to_string())
        }
        2 => {
            let s = core::str::from_utf8(r.len_bytes(MAX_SIG_BYTES)?)
                .map_err(|_| EventError::InvalidUtf8)?;
            ClaimValue::Sig(s.to_string())
        }
        3 => {
            let s = core::str::from_utf8(r.len_bytes(MAX_TYPE_BYTES)?)
                .map_err(|_| EventError::InvalidUtf8)?;
            ClaimValue::Type(s.to_string())
        }
        4 => {
            let va = r.u64()?;
            let len = r.u32()?;
            let data = r.len_bytes(MAX_CONST_BYTES)?.to_vec();
            ClaimValue::Const(ConstClaimValue {
                va,
                len,
                bytes: data,
            })
        }
        5 => {
            let source = core::str::from_utf8(r.len_bytes(MAX_IMPL_SOURCE_BYTES)?)
                .map_err(|_| EventError::InvalidUtf8)?
                .to_string();
            let stub_count = r.u32()? as usize;
            if stub_count > MAX_STUB_ENTRIES {
                return Err(EventError::SizeLimitExceeded);
            }
            let mut stub_spec = Vec::with_capacity(stub_count);
            for _ in 0..stub_count {
                let target = match r.u8()? {
                    1 => StubTarget::TargetVa(r.u64()?),
                    2 => StubTarget::SafeToken(r.u16()?),
                    _ => return Err(EventError::InvalidEnum),
                };
                let candidate_name = core::str::from_utf8(r.len_bytes(MAX_NAME_BYTES)?)
                    .map_err(|_| EventError::InvalidUtf8)?
                    .to_string();
                let arity = r.u8()?;
                let behavior = match r.u8()? {
                    1 => StubBehavior::ReturnConst(r.u64()?),
                    2 => StubBehavior::ReturnArg(r.u8()?),
                    3 => StubBehavior::PureHash,
                    4 => StubBehavior::Trap,
                    _ => return Err(EventError::InvalidEnum),
                };
                stub_spec.push(StubEntry {
                    target,
                    candidate_name,
                    arity,
                    behavior,
                });
            }
            let param_count = r.u32()? as usize;
            if param_count > MAX_INPUT_PARAMS {
                return Err(EventError::SizeLimitExceeded);
            }
            let mut input_domain = Vec::with_capacity(param_count);
            for _ in 0..param_count {
                let param_index = r.u8()?;
                let param_type =
                    DomainParamType::from_u8(r.u8()?).ok_or(EventError::InvalidEnum)?;
                let min_val = r.i64()?;
                let max_val = r.i64()?;
                let allow_null = r.bool()?;
                let bcount = r.u32()? as usize;
                if bcount > MAX_BOUNDARY_VALUES {
                    return Err(EventError::SizeLimitExceeded);
                }
                let mut boundary_values = Vec::with_capacity(bcount);
                for _ in 0..bcount {
                    boundary_values.push(r.i64()?);
                }
                input_domain.push(InputParamDomain {
                    param_index,
                    param_type,
                    min_val,
                    max_val,
                    allow_null,
                    boundary_values,
                });
            }
            ClaimValue::Impl(ImplClaimValue {
                source,
                stub_spec,
                input_domain,
            })
        }
        6 => {
            let tag = NoteTag::from_u8(r.u8()?).ok_or(EventError::InvalidEnum)?;
            let text = core::str::from_utf8(r.len_bytes(MAX_NOTE_BYTES)?)
                .map_err(|_| EventError::InvalidUtf8)?
                .to_string();
            ClaimValue::Note(NoteClaimValue { tag, text })
        }
        t => return Err(EventError::UnknownTag(t)),
    };

    if !r.0.is_empty() {
        return Err(EventError::TrailingBytes);
    }
    val.validate().map_err(|_| EventError::InvalidClaim)?;
    Ok(val)
}

/// Canonical safe handle stored in `claim.value` for `kind = 'impl'` (INV-CLM-1, INV-RED-6).
///
/// Format: `impl@<claim_id>#<sha12>`, where `<sha12>` is the first 12 lowercase hex
/// characters of `SHA-256(source)`.
pub fn impl_claim_handle(claim_id: u64, source: &str) -> String {
    let hex = Sha256::digest(source.as_bytes()).to_hex();
    format!("impl@{claim_id}#{}", &hex[..12])
}

/// Format a [`ClaimValue`] into its safe canonical text for the `claim.value` column.
///
/// For `ClaimValue::Impl`, returns only the safe handle `impl@<claim_id>#<sha12>` so raw
/// candidate C source never appears in `claim.value` or `lyse q` output (INV-CLM-1, INV-RED-6).
pub fn claim_value_table_display(claim_id: u64, val: &ClaimValue) -> String {
    match val {
        ClaimValue::Impl(imp) => impl_claim_handle(claim_id, &imp.source),
        _ => claim_value_display(val),
    }
}

/// Format a [`ClaimValue`] into its full display string (for framed human review prompts).
pub fn claim_value_display(val: &ClaimValue) -> String {
    match val {
        ClaimValue::Name(s) | ClaimValue::Sig(s) | ClaimValue::Type(s) => s.clone(),
        ClaimValue::Const(c) => c.to_canonical_string(),
        ClaimValue::Impl(imp) => imp.source.clone(),
        ClaimValue::Note(n) => format!("{}:{}", n.tag.as_str(), n.text),
    }
}

fn put_len_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("event field fits in u32");
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
}

fn put_fn_id(out: &mut Vec<u8>, id: &FnId) {
    out.extend_from_slice(id.binary_sha256.as_bytes());
    match id.slice_id {
        SliceId::Thin => out.push(1),
        SliceId::MachO {
            cputype,
            cpusubtype,
        } => {
            out.push(2);
            out.extend_from_slice(&cputype.to_le_bytes());
            out.extend_from_slice(&cpusubtype.to_le_bytes());
        }
    }
    out.extend_from_slice(&id.entry_va.to_le_bytes());
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], EventError> {
        if self.0.len() < n {
            return Err(EventError::UnexpectedEof);
        }
        let (head, tail) = self.0.split_at(n);
        self.0 = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, EventError> {
        Ok(self.take(1)?[0])
    }

    fn bool(&mut self) -> Result<bool, EventError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(EventError::InvalidEnum),
        }
    }

    fn u16(&mut self) -> Result<u16, EventError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, EventError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, EventError> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn i64(&mut self) -> Result<i64, EventError> {
        let b = self.take(8)?;
        Ok(i64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], EventError> {
        let b = self.take(N)?;
        let mut out = [0u8; N];
        out.copy_from_slice(b);
        Ok(out)
    }

    fn len_bytes(&mut self, cap: usize) -> Result<&'a [u8], EventError> {
        let len = self.u32()? as usize;
        if len > cap {
            return Err(EventError::SizeLimitExceeded);
        }
        self.take(len)
    }

    fn fn_id(&mut self) -> Result<FnId, EventError> {
        let binary_sha256 = BinarySha256::from_bytes(self.fixed::<32>()?);
        let slice_id = match self.u8()? {
            1 => SliceId::Thin,
            2 => SliceId::MachO {
                cputype: self.u32()?,
                cpusubtype: self.u32()?,
            },
            _ => return Err(EventError::InvalidEnum),
        };
        let entry_va = self.u64()?;
        Ok(FnId {
            binary_sha256,
            slice_id,
            entry_va,
        })
    }
}
