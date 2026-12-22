//! OPC UA binary encoding (Part 6, §5.2): traits, bounded decoder and errors.
//!
//! Port of node-opcua `node-opcua-binary-stream` and the encode/decode helpers of
//! `node-opcua-basic-types`.
//!
//! * [`BinaryEncode`] computes the encoded size and writes a value into any [`BufMut`].
//! * [`BinaryDecode`] reads a value from a [`Decoder`], which wraps the input slice together
//!   with the [`DecodingOptions`] limits and the current nesting depth.
//!
//! The decoder never panics and never allocates more than what the input can actually
//! contain: every length prefix is validated against the configured limits **and** against
//! the number of remaining bytes before any allocation takes place.

use std::cell::Cell;
use std::sync::Arc;

use bytes::BufMut;

pub use crate::budget::{MemoryBudget, MemoryReservation, Reserved};
use crate::{NodeId, StatusCode};

/// Limits applied while decoding untrusted input.
///
/// The defaults are deliberately conservative and suitable for a server exposed on a
/// network; raise them explicitly where larger values are expected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodingOptions {
    /// Maximum length in bytes of a `String` (and of string identifiers, locale ids...).
    pub max_string_length: usize,
    /// Maximum length in bytes of a `ByteString`, `XmlElement` or extension object body.
    pub max_byte_string_length: usize,
    /// Maximum number of elements of any array.
    pub max_array_length: usize,
    /// Maximum size of a complete message handed to [`decode_from_slice`].
    pub max_message_size: usize,
    /// Maximum nesting depth of `Variant`, `DataValue`, `ExtensionObject` and
    /// `DiagnosticInfo` values.
    pub max_recursion_depth: u32,
    /// Maximum memory, in bytes, that the decoded values of one message may occupy
    /// (estimated: `size_of` of every array element plus a fixed cost per nested
    /// `Variant` / `DataValue` / `ExtensionObject` / `DiagnosticInfo`; string and byte string
    /// contents are bounded by the input size). It bounds the in-memory amplification of
    /// compact encodings: a `DataValue` takes 1 byte on the wire and about 80 in memory.
    pub max_decoded_memory: usize,
    /// Optional budget shared by all the decoders using these options (e.g. all the
    /// connections of a server), in addition to the per-message `max_decoded_memory`.
    /// See [`MemoryBudget`] for the accounting model. `None` (the default) disables it.
    pub memory_budget: Option<Arc<MemoryBudget>>,
}

impl DecodingOptions {
    /// Default maximum string length (65 535 bytes).
    pub const DEFAULT_MAX_STRING_LENGTH: usize = 65_535;
    /// Default maximum byte string length (16 MiB).
    pub const DEFAULT_MAX_BYTE_STRING_LENGTH: usize = 16 * 1024 * 1024;
    /// Default maximum array length (100 000 elements).
    pub const DEFAULT_MAX_ARRAY_LENGTH: usize = 100_000;
    /// Default maximum message size (16 MiB).
    pub const DEFAULT_MAX_MESSAGE_SIZE: usize = 16 * 1024 * 1024;
    /// Default maximum nesting depth (64).
    pub const DEFAULT_MAX_RECURSION_DEPTH: u32 = 64;
    /// Default maximum decoded memory per message (128 MiB, 8 × the default message size).
    pub const DEFAULT_MAX_DECODED_MEMORY: usize = 128 * 1024 * 1024;
    /// Memory charged for every nested value (boxed payloads of `Variant`, `DataValue`...).
    pub const NESTED_VALUE_COST: usize = 64;
}

impl Default for DecodingOptions {
    fn default() -> Self {
        Self {
            max_string_length: Self::DEFAULT_MAX_STRING_LENGTH,
            max_byte_string_length: Self::DEFAULT_MAX_BYTE_STRING_LENGTH,
            max_array_length: Self::DEFAULT_MAX_ARRAY_LENGTH,
            max_message_size: Self::DEFAULT_MAX_MESSAGE_SIZE,
            max_recursion_depth: Self::DEFAULT_MAX_RECURSION_DEPTH,
            max_decoded_memory: Self::DEFAULT_MAX_DECODED_MEMORY,
            memory_budget: None,
        }
    }
}

impl DecodingOptions {
    /// These options sharing `budget` (see [`MemoryBudget`]).
    pub fn with_memory_budget(mut self, budget: Arc<MemoryBudget>) -> Self {
        self.memory_budget = Some(budget);
        self
    }
}

/// Error raised while encoding or decoding.
///
/// Convert it into a [`StatusCode`] with [`EncodingError::status_code`] or `From`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum EncodingError {
    /// The input ended before the value was complete.
    #[error("unexpected end of input: {needed} bytes needed, {remaining} remaining")]
    EndOfStream {
        /// Bytes required by the current read.
        needed: usize,
        /// Bytes left in the input.
        remaining: usize,
    },
    /// A length or size exceeds the configured [`DecodingOptions`] limit.
    #[error("{what} length {length} exceeds the limit of {limit}")]
    LimitExceeded {
        /// What was being decoded (`"string"`, `"array"`...).
        what: &'static str,
        /// The declared length.
        length: usize,
        /// The configured limit.
        limit: usize,
    },
    /// A length prefix is negative (other than -1, which means null).
    #[error("invalid {what} length {length}")]
    InvalidLength {
        /// What was being decoded.
        what: &'static str,
        /// The declared length.
        length: i64,
    },
    /// The maximum nesting depth was exceeded.
    #[error("maximum nesting depth of {0} exceeded")]
    DepthExceeded(u32),
    /// A string is not valid UTF-8.
    #[error("string is not valid UTF-8")]
    InvalidUtf8,
    /// An enumeration value is not defined.
    #[error("invalid value {value} for enumeration {type_name}")]
    InvalidEnumValue {
        /// Enumeration type name.
        type_name: &'static str,
        /// The offending value.
        value: i64,
    },
    /// The input is structurally invalid.
    #[error("invalid data: {0}")]
    InvalidData(&'static str),
    /// Bytes remain after the value was decoded and none were expected.
    #[error("{0} trailing bytes after the decoded value")]
    TrailingBytes(usize),
    /// The type id prefix of a service message is unknown or not a supported service.
    #[error("unsupported service or unknown type id {0}")]
    UnsupportedService(Box<NodeId>),
    /// The value cannot be encoded (e.g. a string longer than `i32::MAX`).
    #[error("cannot encode: {0}")]
    Encoding(&'static str),
    /// The output buffer has no room left.
    #[error("output buffer is full")]
    BufferFull,
}

impl EncodingError {
    /// The OPC UA status code corresponding to this error.
    ///
    /// * limits and nesting depth → `BadEncodingLimitsExceeded`
    /// * unknown service → `BadServiceUnsupported`
    /// * encoder errors → `BadEncodingError`
    /// * everything else → `BadDecodingError`
    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::LimitExceeded { .. } | Self::DepthExceeded(_) => StatusCode::BAD_ENCODING_LIMITS_EXCEEDED,
            Self::UnsupportedService(_) => StatusCode::BAD_SERVICE_UNSUPPORTED,
            Self::Encoding(_) | Self::BufferFull => StatusCode::BAD_ENCODING_ERROR,
            Self::EndOfStream { .. }
            | Self::InvalidLength { .. }
            | Self::InvalidUtf8
            | Self::InvalidEnumValue { .. }
            | Self::InvalidData(_)
            | Self::TrailingBytes(_) => StatusCode::BAD_DECODING_ERROR,
        }
    }
}

impl From<EncodingError> for StatusCode {
    fn from(e: EncodingError) -> Self {
        e.status_code()
    }
}

/// Result type of all encoding and decoding operations.
pub type EncodingResult<T> = Result<T, EncodingError>;

/// A value that can be written in the OPC UA binary encoding.
pub trait BinaryEncode {
    /// Exact number of bytes [`encode`](Self::encode) will write.
    fn byte_len(&self) -> usize;

    /// Write the value into `buf`.
    ///
    /// Fails with [`EncodingError::BufferFull`] if `buf` has no room left (growable buffers
    /// such as `Vec<u8>` or `BytesMut` never do), or [`EncodingError::Encoding`] if the value
    /// cannot be represented (e.g. a string longer than `i32::MAX` bytes).
    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()>;
}

/// A value that can be read from the OPC UA binary encoding.
pub trait BinaryDecode: Sized {
    /// Read one value from `dec`.
    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self>;
}

/// Bounded reader over a byte slice.
///
/// All reads are checked: they fail with [`EncodingError::EndOfStream`] instead of
/// panicking, and length prefixes are validated against the [`DecodingOptions`].
#[derive(Debug)]
pub struct Decoder<'a> {
    data: &'a [u8],
    pos: usize,
    options: &'a DecodingOptions,
    depth: u32,
    charged: usize,
    /// `charged` value up to which the global budget is already reserved (`usize::MAX`
    /// when there is no budget or this decoder does not reserve).
    reserved_upto: usize,
    reservation: MemoryReservation,
}

impl Clone for Decoder<'_> {
    /// The clone starts without reservation and reserves its own when it charges memory.
    fn clone(&self) -> Self {
        Self {
            data: self.data,
            pos: self.pos,
            options: self.options,
            depth: self.depth,
            charged: self.charged,
            reserved_upto: if self.options.memory_budget.is_some() {
                0
            } else {
                usize::MAX
            },
            reservation: MemoryReservation::none(),
        }
    }
}

impl<'a> Decoder<'a> {
    /// Create a decoder over `data`.
    ///
    /// This does not check `max_message_size`; [`decode_from_slice`] does.
    ///
    /// When the options carry a [`MemoryBudget`], the memory charged by this decoder is
    /// reserved from it and released when the decoder is dropped, unless the reservation
    /// is taken with [`take_reservation`](Self::take_reservation).
    pub fn new(data: &'a [u8], options: &'a DecodingOptions) -> Self {
        Self {
            data,
            pos: 0,
            options,
            depth: 0,
            charged: 0,
            reserved_upto: if options.memory_budget.is_some() {
                0
            } else {
                usize::MAX
            },
            reservation: MemoryReservation::none(),
        }
    }

    /// Create a decoder over another slice (e.g. an extension object body) that inherits
    /// the options, the current nesting depth and the memory already charged by `self`
    /// (copy its [`charged`](Self::charged) value back with [`charge`](Self::charge) once done).
    ///
    /// The sub-decoder checks `max_decoded_memory` but does not reserve from the global
    /// [`MemoryBudget`]: the parent reserves when the charge is copied back.
    pub fn sub_decoder(&self, data: &'a [u8]) -> Decoder<'a> {
        Decoder {
            data,
            pos: 0,
            options: self.options,
            depth: self.depth,
            charged: self.charged,
            reserved_upto: usize::MAX,
            reservation: MemoryReservation::none(),
        }
    }

    /// Take the reservation made from the global [`MemoryBudget`] so far (empty without
    /// budget), e.g. to keep it alive with the decoded value; later charges reserve anew.
    pub fn take_reservation(&mut self) -> MemoryReservation {
        if self.reserved_upto != usize::MAX {
            self.reserved_upto = self.charged;
        }
        std::mem::take(&mut self.reservation)
    }

    /// Reserve `bytes` from the global budget in addition to the charged memory (e.g. the
    /// size of the input, see [`decode_reserved`]); no-op without budget.
    pub fn reserve_extra(&mut self, bytes: usize) -> EncodingResult<()> {
        match &self.options.memory_budget {
            Some(budget) if self.reserved_upto != usize::MAX => {
                if self.reservation.budget().is_none() {
                    self.reservation = budget.try_reserve(bytes)?;
                    Ok(())
                } else {
                    self.reservation.grow(bytes)
                }
            }
            _ => Ok(()),
        }
    }

    #[cold]
    fn reserve_global(&mut self) -> EncodingResult<()> {
        let Some(budget) = &self.options.memory_budget else {
            self.reserved_upto = usize::MAX;
            return Ok(());
        };
        let needed = self.charged.saturating_sub(self.reserved_upto);
        let chunk = needed.max(MemoryBudget::RESERVATION_CHUNK);
        // never reserve beyond what the per-message limit allows
        let chunk = chunk.min(
            self.options
                .max_decoded_memory
                .saturating_sub(self.reserved_upto)
                .max(needed),
        );
        if self.reservation.budget().is_none() {
            self.reservation = budget.try_reserve(chunk)?;
        } else {
            self.reservation.grow(chunk)?;
        }
        self.reserved_upto = self.reserved_upto.saturating_add(chunk);
        Ok(())
    }

    /// The decoding limits.
    pub fn options(&self) -> &'a DecodingOptions {
        self.options
    }

    /// Number of bytes consumed so far.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Number of bytes left.
    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    /// `true` when all input has been consumed.
    pub fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    /// Current nesting depth.
    pub fn depth(&self) -> u32 {
        self.depth
    }

    /// The bytes not consumed yet.
    pub fn rest(&self) -> &'a [u8] {
        self.data.get(self.pos..).unwrap_or(&[])
    }

    /// Consume `n` bytes and return them.
    pub fn read_bytes(&mut self, n: usize) -> EncodingResult<&'a [u8]> {
        let remaining = self.remaining();
        if n > remaining {
            return Err(EncodingError::EndOfStream { needed: n, remaining });
        }
        let end = self.pos + n;
        let out = self
            .data
            .get(self.pos..end)
            .ok_or(EncodingError::EndOfStream { needed: n, remaining })?;
        self.pos = end;
        Ok(out)
    }

    /// Consume `n` bytes without returning them.
    pub fn skip(&mut self, n: usize) -> EncodingResult<()> {
        self.read_bytes(n).map(|_| ())
    }

    /// Consume exactly `N` bytes into an array.
    pub fn read_array<const N: usize>(&mut self) -> EncodingResult<[u8; N]> {
        let s = self.read_bytes(N)?;
        s.try_into().map_err(|_| EncodingError::EndOfStream {
            needed: N,
            remaining: s.len(),
        })
    }

    /// Read one byte.
    pub fn read_u8(&mut self) -> EncodingResult<u8> {
        let [b] = self.read_array::<1>()?;
        Ok(b)
    }

    /// Read a little-endian `i32`.
    pub fn read_i32(&mut self) -> EncodingResult<i32> {
        Ok(i32::from_le_bytes(self.read_array()?))
    }

    /// Read a little-endian `u16`.
    pub fn read_u16(&mut self) -> EncodingResult<u16> {
        Ok(u16::from_le_bytes(self.read_array()?))
    }

    /// Read a little-endian `u32`.
    pub fn read_u32(&mut self) -> EncodingResult<u32> {
        Ok(u32::from_le_bytes(self.read_array()?))
    }

    /// Read an `Int32` length prefix.
    ///
    /// Returns `None` for -1 (null), fails with [`EncodingError::InvalidLength`] for other
    /// negative values and with [`EncodingError::LimitExceeded`] above `limit`. The caller
    /// must still check that enough bytes remain (see [`read_bytes`](Self::read_bytes)).
    pub fn read_length(&mut self, what: &'static str, limit: usize) -> EncodingResult<Option<usize>> {
        let raw = self.read_i32()?;
        if raw == -1 {
            return Ok(None);
        }
        let length = usize::try_from(raw).map_err(|_| EncodingError::InvalidLength {
            what,
            length: raw.into(),
        })?;
        if length > limit {
            return Err(EncodingError::LimitExceeded { what, length, limit });
        }
        Ok(Some(length))
    }

    /// Read an array length prefix, checked against `max_array_length` and against the
    /// remaining input (every encoded element takes at least one byte).
    pub fn read_array_length(&mut self) -> EncodingResult<Option<usize>> {
        let len = self.read_length("array", self.options.max_array_length)?;
        if let Some(n) = len {
            let remaining = self.remaining();
            if n > remaining {
                return Err(EncodingError::EndOfStream { needed: n, remaining });
            }
        }
        Ok(len)
    }

    /// Memory charged so far (see [`DecodingOptions::max_decoded_memory`]).
    pub fn charged(&self) -> usize {
        self.charged
    }

    /// Account for `bytes` of decoded memory, failing with [`EncodingError::LimitExceeded`]
    /// above `max_decoded_memory`. Array decoders call it before decoding the elements.
    ///
    /// With a [`MemoryBudget`] in the options, the charged memory is also reserved from it
    /// (by chunks), failing with `LimitExceeded` (`"global decoded memory"`) when exhausted.
    #[inline]
    pub fn charge(&mut self, bytes: usize) -> EncodingResult<()> {
        self.charged = self.charged.saturating_add(bytes);
        let limit = self.options.max_decoded_memory;
        if self.charged > limit {
            return Err(EncodingError::LimitExceeded {
                what: "decoded memory",
                length: self.charged,
                limit,
            });
        }
        if self.charged > self.reserved_upto {
            self.reserve_global()?;
        }
        Ok(())
    }

    /// Charge the memory of `n` array elements of type `T`.
    #[inline]
    pub fn charge_array<T>(&mut self, n: usize) -> EncodingResult<()> {
        self.charge(n.saturating_mul(std::mem::size_of::<T>()))
    }

    /// Run `f` one nesting level deeper, failing with [`EncodingError::DepthExceeded`] when
    /// `max_recursion_depth` would be exceeded.
    pub fn with_nested<T>(&mut self, f: impl FnOnce(&mut Self) -> EncodingResult<T>) -> EncodingResult<T> {
        let max = self.options.max_recursion_depth;
        if self.depth >= max {
            return Err(EncodingError::DepthExceeded(max));
        }
        self.charge(DecodingOptions::NESTED_VALUE_COST)?;
        self.depth += 1;
        let r = f(self);
        self.depth -= 1;
        r
    }

    /// Decode a value of type `T`.
    pub fn decode<T: BinaryDecode>(&mut self) -> EncodingResult<T> {
        T::decode(self)
    }
}

/// Maximum nesting depth of the values the encoders accept (A-03): `Variant` arrays of
/// `Variant`, `DataValue`, `DiagnosticInfo` and decoded `ExtensionObject` bodies each count
/// one level. Deeper values (which only the application can build: decoding is bounded by
/// `max_recursion_depth`) fail to encode with [`EncodingError::DepthExceeded`] instead of
/// overflowing the stack; their `byte_len` is then meaningless (0 for the too-deep part).
pub const MAX_ENCODING_DEPTH: u32 = 256;

thread_local! {
    static ENCODE_DEPTH: Cell<u32> = const { Cell::new(0) };
}

/// RAII guard counting the nesting depth of the encoder on the current thread (A-03).
///
/// [`EncodeDepthGuard::enter`] fails with [`EncodingError::DepthExceeded`] beyond
/// [`MAX_ENCODING_DEPTH`]; the level is released when the guard is dropped. Use it in
/// hand-written [`BinaryEncode`] implementations of recursive types.
#[derive(Debug)]
pub struct EncodeDepthGuard(());

impl EncodeDepthGuard {
    /// Enter one nesting level.
    #[inline]
    pub fn enter() -> EncodingResult<Self> {
        ENCODE_DEPTH.with(|d| {
            let v = d.get();
            if v >= MAX_ENCODING_DEPTH {
                Err(EncodingError::DepthExceeded(MAX_ENCODING_DEPTH))
            } else {
                d.set(v + 1);
                Ok(Self(()))
            }
        })
    }

    /// Current depth on this thread.
    pub fn current() -> u32 {
        ENCODE_DEPTH.with(Cell::get)
    }
}

impl Drop for EncodeDepthGuard {
    #[inline]
    fn drop(&mut self) {
        ENCODE_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
    }
}

/// `byte_len` one nesting level deeper; 0 beyond [`MAX_ENCODING_DEPTH`] (encoding then fails).
#[inline]
pub(crate) fn nested_byte_len(f: impl FnOnce() -> usize) -> usize {
    match EncodeDepthGuard::enter() {
        Ok(_g) => f(),
        Err(_) => 0,
    }
}

/// Fail with [`EncodingError::BufferFull`] unless `buf` can take `n` more bytes.
#[inline]
pub fn ensure_capacity<B: BufMut + ?Sized>(buf: &B, n: usize) -> EncodingResult<()> {
    if buf.remaining_mut() < n {
        Err(EncodingError::BufferFull)
    } else {
        Ok(())
    }
}

/// Write raw bytes (no length prefix).
#[inline]
pub fn write_bytes<B: BufMut + ?Sized>(buf: &mut B, bytes: &[u8]) -> EncodingResult<()> {
    ensure_capacity(buf, bytes.len())?;
    buf.put_slice(bytes);
    Ok(())
}

/// Write an `Int32` length prefix (`None` → -1).
pub fn write_length<B: BufMut + ?Sized>(buf: &mut B, len: Option<usize>) -> EncodingResult<()> {
    let v = match len {
        None => -1,
        Some(n) => i32::try_from(n).map_err(|_| EncodingError::Encoding("length exceeds i32::MAX"))?,
    };
    write_bytes(buf, &v.to_le_bytes())
}

/// Encode `value` into a new `Vec<u8>`.
pub fn encode_to_vec<T: BinaryEncode + ?Sized>(value: &T) -> EncodingResult<Vec<u8>> {
    let mut v = Vec::with_capacity(value.byte_len());
    value.encode(&mut v)?;
    Ok(v)
}

/// Decode a complete value from `bytes`.
///
/// Fails with [`EncodingError::LimitExceeded`] if `bytes` is larger than
/// `max_message_size` and with [`EncodingError::TrailingBytes`] if the value does not use the
/// whole input. Use [`decode_prefix`] to accept trailing bytes.
pub fn decode_from_slice<T: BinaryDecode>(bytes: &[u8], options: &DecodingOptions) -> EncodingResult<T> {
    let (value, used) = decode_prefix(bytes, options)?;
    let trailing = bytes.len().saturating_sub(used);
    if trailing != 0 {
        return Err(EncodingError::TrailingBytes(trailing));
    }
    Ok(value)
}

/// Decode a complete value like [`decode_from_slice`] and return it with its reservation
/// from the global [`MemoryBudget`] of `options` (an empty reservation without budget).
///
/// The reservation covers the charged decoded memory plus `bytes.len()` (an upper bound of
/// the string contents); keep the [`Reserved`] alive for as long as the value is in use.
pub fn decode_reserved<T: BinaryDecode>(
    bytes: &[u8],
    options: &DecodingOptions,
) -> EncodingResult<Reserved<T>> {
    if bytes.len() > options.max_message_size {
        return Err(EncodingError::LimitExceeded {
            what: "message",
            length: bytes.len(),
            limit: options.max_message_size,
        });
    }
    let mut dec = Decoder::new(bytes, options);
    dec.reserve_extra(bytes.len())?;
    let value = T::decode(&mut dec)?;
    let trailing = dec.remaining();
    if trailing != 0 {
        return Err(EncodingError::TrailingBytes(trailing));
    }
    Ok(Reserved {
        value,
        reservation: dec.take_reservation(),
    })
}

/// Decode a value from the start of `bytes`, returning it with the number of bytes used.
pub fn decode_prefix<T: BinaryDecode>(bytes: &[u8], options: &DecodingOptions) -> EncodingResult<(T, usize)> {
    if bytes.len() > options.max_message_size {
        return Err(EncodingError::LimitExceeded {
            what: "message",
            length: bytes.len(),
            limit: options.max_message_size,
        });
    }
    let mut dec = Decoder::new(bytes, options);
    let value = T::decode(&mut dec)?;
    Ok((value, dec.position()))
}

// ---------------------------------------------------------------------------------------------
// Primitive types
// ---------------------------------------------------------------------------------------------

macro_rules! impl_numeric {
    ($($t:ty => $n:literal),* $(,)?) => {$(
        impl BinaryEncode for $t {
            #[inline]
            fn byte_len(&self) -> usize {
                $n
            }
            #[inline]
            fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {
                write_bytes(buf, &self.to_le_bytes())
            }
        }
        impl BinaryDecode for $t {
            #[inline]
            fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
                Ok(<$t>::from_le_bytes(dec.read_array::<$n>()?))
            }
        }
    )*};
}

impl_numeric!(i8 => 1, u8 => 1, i16 => 2, u16 => 2, i32 => 4, u32 => 4, i64 => 8, u64 => 8, f32 => 4, f64 => 8);

impl BinaryEncode for bool {
    #[inline]
    fn byte_len(&self) -> usize {
        1
    }
    #[inline]
    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {
        write_bytes(buf, &[u8::from(*self)])
    }
}

impl BinaryDecode for bool {
    /// Any non-zero byte decodes as `true` (Part 6, §5.2.2.1).
    #[inline]
    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        Ok(dec.read_u8()? != 0)
    }
}

// ---------------------------------------------------------------------------------------------
// Arrays
// ---------------------------------------------------------------------------------------------

/// Encoded size of a (non-null) array.
pub fn array_byte_len<T: BinaryEncode>(values: &[T]) -> usize {
    4 + values.iter().map(BinaryEncode::byte_len).sum::<usize>()
}

/// Encode a (non-null) array: `Int32` length followed by the elements.
pub fn encode_array<T: BinaryEncode, B: BufMut + ?Sized>(values: &[T], buf: &mut B) -> EncodingResult<()> {
    write_length(buf, Some(values.len()))?;
    for v in values {
        v.encode(buf)?;
    }
    Ok(())
}

/// Number of elements to pre-allocate for a declared array length: never more than 64 KiB
/// up front, the vector grows as elements are actually decoded.
#[inline]
pub(crate) fn prealloc_len<T>(declared: usize) -> usize {
    const MAX_PREALLOC_BYTES: usize = 64 * 1024;
    declared.min(MAX_PREALLOC_BYTES / std::mem::size_of::<T>().max(1))
}

/// Decode an array; `None` for a null array (length -1).
pub fn decode_array<T: BinaryDecode>(dec: &mut Decoder<'_>) -> EncodingResult<Option<Vec<T>>> {
    match dec.read_array_length()? {
        None => Ok(None),
        Some(n) => {
            dec.charge_array::<T>(n)?;
            let mut v = Vec::with_capacity(prealloc_len::<T>(n));
            for _ in 0..n {
                v.push(T::decode(dec)?);
            }
            Ok(Some(v))
        }
    }
}

/// `Option<Vec<T>>` is the OPC UA array: `None` is the null array (length -1).
impl<T: BinaryEncode> BinaryEncode for Option<Vec<T>> {
    fn byte_len(&self) -> usize {
        match self {
            None => 4,
            Some(v) => array_byte_len(v),
        }
    }
    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {
        match self {
            None => write_length(buf, None),
            Some(v) => encode_array(v, buf),
        }
    }
}

impl<T: BinaryDecode> BinaryDecode for Option<Vec<T>> {
    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        decode_array(dec)
    }
}

/// A `Vec<T>` encodes as a non-null array; a null array decodes as an empty `Vec`.
impl<T: BinaryEncode> BinaryEncode for Vec<T> {
    fn byte_len(&self) -> usize {
        array_byte_len(self)
    }
    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {
        encode_array(self, buf)
    }
}

impl<T: BinaryDecode> BinaryDecode for Vec<T> {
    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        Ok(decode_array(dec)?.unwrap_or_default())
    }
}

impl<T: BinaryEncode + ?Sized> BinaryEncode for Box<T> {
    fn byte_len(&self) -> usize {
        (**self).byte_len()
    }
    fn encode<B: BufMut + ?Sized>(&self, buf: &mut B) -> EncodingResult<()> {
        (**self).encode(buf)
    }
}

impl<T: BinaryDecode> BinaryDecode for Box<T> {
    fn decode(dec: &mut Decoder<'_>) -> EncodingResult<Self> {
        T::decode(dec).map(Box::new)
    }
}
