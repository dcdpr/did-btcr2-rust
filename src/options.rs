//! The values of the resolution options `versionId`, `versionTime` and
//! `minConf`, each held by a type that allows only what the specification
//! does (did-btcr2/src/data-structures.md:344-346).
//!
//! These are the only parsers of the three options: a caller that takes one
//! as text parses it with [`FromStr`], and one that takes `minConf` from a
//! JSON body reads it with [`MinConf::from_json_value`]. Each refusal converts
//! to a [`Btcr2Error`] with the code `INVALID_OPTIONS`, and no refusal repeats
//! the value it refuses.
#![warn(clippy::unwrap_used)]

use std::fmt;
use std::num::NonZeroU64;
use std::str::FromStr;

use chrono::{DateTime, Datelike as _, NaiveDate, Timelike as _};
use serde_json::Value;

use crate::error::Btcr2Error;

/// 2^53 - 1, the largest value `versionId` and `minConf` may take
/// (did-btcr2/src/data-structures.md:344, :346).
const MAX_OPTION_INTEGER: u64 = (1 << 53) - 1;

/// [`MAX_OPTION_INTEGER`] as a double, which holds it exactly.
const MAX_OPTION_INTEGER_F64: f64 = 9_007_199_254_740_991.0;

/// 0000-01-01T00:00:00Z in Unix seconds, the earliest `versionTime`.
const FIRST_VERSION_TIME: i64 = -62_167_219_200;

/// 9999-12-31T23:59:59Z in Unix seconds, the latest `versionTime`.
const LAST_VERSION_TIME: i64 = 253_402_300_799;

/// The lexical rule `versionId` and the text form of `minConf` share: one or
/// more ASCII digits that do not start with `0`
/// (did-btcr2/src/data-structures.md:344). It does not bound the value.
fn has_integer_form(text: &str) -> bool {
    !text.is_empty() && !text.starts_with('0') && text.bytes().all(|b| b.is_ascii_digit())
}

/// `value` when it is from 1 to [`MAX_OPTION_INTEGER`].
const fn in_integer_range(value: u64) -> Option<NonZeroU64> {
    if value > MAX_OPTION_INTEGER {
        return None;
    }
    NonZeroU64::new(value)
}

/// The value of a text that [`has_integer_form`], when it is in range. A text
/// too long for a `u64` is out of range too.
fn integer_value(text: &str) -> Option<NonZeroU64> {
    text.parse().ok().and_then(in_integer_range)
}

/// The `versionId` resolution option: a version number from 1 to 2^53 - 1
/// (did-btcr2/src/data-structures.md:344).
///
/// The inner number is private: a `VersionId` is made only through
/// [`FromStr`], which applies the option's lexical rule, or
/// [`TryFrom<u64>`], which checks the range. [`Display`](fmt::Display) writes
/// the text the specification asks for.
///
/// ```
/// use did_btcr2::VersionId;
///
/// let version: VersionId = "2".parse()?;
/// assert_eq!(version.get(), 2);
/// assert!("02".parse::<VersionId>().is_err());
/// # Ok::<(), did_btcr2::VersionIdError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VersionId(NonZeroU64);

impl VersionId {
    /// The version number.
    pub const fn get(self) -> u64 {
        self.0.get()
    }
}

impl TryFrom<u64> for VersionId {
    type Error = VersionIdError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        in_integer_range(value)
            .map(Self)
            .ok_or(VersionIdError::OutOfRange)
    }
}

/// ASCII digits that do not start with `0`, at most 2^53 - 1.
impl FromStr for VersionId {
    type Err = VersionIdError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if !has_integer_form(text) {
            return Err(VersionIdError::Form);
        }
        integer_value(text)
            .map(Self)
            .ok_or(VersionIdError::OutOfRange)
    }
}

impl fmt::Display for VersionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// The `minConf` resolution option: how many confirmations a Beacon Signal's
/// transaction needs, from 1 to 2^53 - 1
/// (did-btcr2/src/data-structures.md:346).
///
/// The inner number is private: a `MinConf` is made only through [`FromStr`]
/// (the text form), [`MinConf::from_json_value`] (the text or the JSON number
/// form), or [`TryFrom<u64>`] and [`MinConf::new`], which check the range.
///
/// ```
/// use did_btcr2::MinConf;
///
/// let min_conf: MinConf = "6".parse()?;
/// assert_eq!(min_conf, MinConf::from_json_value(&serde_json::json!(6.0))?);
/// assert!("+6".parse::<MinConf>().is_err());
/// # Ok::<(), did_btcr2::MinConfError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MinConf(NonZeroU64);

impl MinConf {
    /// `value` as a `minConf`, or `None` when it is not from 1 to 2^53 - 1.
    /// [`TryFrom<u64>`] is the same check with a typed error; this one is for
    /// `const` values.
    pub const fn new(value: u64) -> Option<Self> {
        match in_integer_range(value) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }

    /// The number of confirmations.
    pub const fn get(self) -> u64 {
        self.0.get()
    }

    /// Read `minConf` from its JSON value: a string by the text rule, or a
    /// number from 1 to 2^53 - 1 with an integer value, `6.0` included
    /// (did-btcr2/src/data-structures.md:346).
    ///
    /// # Errors
    ///
    /// [`MinConfError::OutOfRange`] for a number below 1 or above 2^53 - 1,
    /// [`MinConfError::Form`] for a number in between that has a fraction and
    /// for a value of any other JSON type. A string fails as its
    /// [`FromStr`] does.
    pub fn from_json_value(value: &Value) -> Result<Self, MinConfError> {
        let number = match value {
            Value::String(text) => return text.parse(),
            Value::Number(number) => number,
            _ => return Err(MinConfError::Form),
        };
        if let Some(integer) = number.as_u64() {
            return Self::try_from(integer);
        }
        // I-JSON numbers are doubles, so a written fraction that rounds away
        // is the integer it rounds to. serde_json's `arbitrary_precision`
        // keeps the written digits, and reading the double here gives both
        // builds the same answer. A number with no finite double, which only
        // that feature lets through, is above the bound.
        match number.as_f64() {
            Some(double) if (1.0..=MAX_OPTION_INTEGER_F64).contains(&double) => {
                if double.fract() == 0.0 {
                    Self::try_from(double as u64)
                } else {
                    Err(MinConfError::Form)
                }
            }
            _ => Err(MinConfError::OutOfRange),
        }
    }
}

impl TryFrom<u64> for MinConf {
    type Error = MinConfError;

    fn try_from(value: u64) -> Result<Self, Self::Error> {
        Self::new(value).ok_or(MinConfError::OutOfRange)
    }
}

/// The text form, by the rule of `versionId`: ASCII digits that do not start
/// with `0`, at most 2^53 - 1.
impl FromStr for MinConf {
    type Err = MinConfError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if !has_integer_form(text) {
            return Err(MinConfError::Form);
        }
        integer_value(text)
            .map(Self)
            .ok_or(MinConfError::OutOfRange)
    }
}

impl fmt::Display for MinConf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// The `versionTime` resolution option: a UTC time in whole seconds, in the
/// years 0000 to 9999 (did-btcr2/src/data-structures.md:345).
///
/// Its one text form is `YYYY-MM-DDThh:mm:ssZ`, naming a date and time that
/// exist. An offset (`+00:00` included), a fraction, a lowercase `t` or `z`
/// and hour 24 do not have that form. A second of `60` is not an XML Datetime
/// value (XML Schema 1.1 has no leap seconds), so it is refused too.
///
/// The seconds are private: a `VersionTime` is made only through [`FromStr`]
/// or [`TryFrom<i64>`], which takes Unix seconds and checks the range.
///
/// ```
/// use did_btcr2::VersionTime;
///
/// let time: VersionTime = "2026-01-02T03:04:05Z".parse()?;
/// assert_eq!(time.unix_seconds(), 1_767_323_045);
/// assert_eq!(time.to_string(), "2026-01-02T03:04:05Z");
/// assert!("2026-01-02T03:04:05+00:00".parse::<VersionTime>().is_err());
/// # Ok::<(), did_btcr2::VersionTimeError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct VersionTime(i64);

impl VersionTime {
    /// Seconds since 1970-01-01T00:00:00Z, negative before it.
    pub const fn unix_seconds(self) -> i64 {
        self.0
    }
}

/// Unix seconds.
impl TryFrom<i64> for VersionTime {
    type Error = VersionTimeError;

    fn try_from(seconds: i64) -> Result<Self, Self::Error> {
        if (FIRST_VERSION_TIME..=LAST_VERSION_TIME).contains(&seconds) {
            Ok(Self(seconds))
        } else {
            Err(VersionTimeError::OutOfRange)
        }
    }
}

/// `YYYY-MM-DDThh:mm:ssZ`. The bytes are checked against that shape before
/// anything reads them as a time: time libraries accept more, a second of
/// `60` among it.
impl FromStr for VersionTime {
    type Err = VersionTimeError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const SHAPE: &[u8; 20] = b"dddd-dd-ddTdd:dd:ddZ";
        let bytes: &[u8; 20] = text
            .as_bytes()
            .try_into()
            .map_err(|_| VersionTimeError::Form)?;
        let fits = bytes.iter().zip(SHAPE).all(|(byte, shape)| match shape {
            b'd' => byte.is_ascii_digit(),
            literal => byte == literal,
        });
        if !fits {
            return Err(VersionTimeError::Form);
        }

        // Every byte read here is an ASCII digit.
        let number = |digits: &[u8]| {
            digits
                .iter()
                .fold(0u32, |n, digit| n * 10 + u32::from(digit - b'0'))
        };
        let year = number(&bytes[0..4]).cast_signed();
        let time = NaiveDate::from_ymd_opt(year, number(&bytes[5..7]), number(&bytes[8..10]))
            .and_then(|date| {
                date.and_hms_opt(
                    number(&bytes[11..13]),
                    number(&bytes[14..16]),
                    number(&bytes[17..19]),
                )
            })
            .ok_or(VersionTimeError::NoSuchTime)?;
        Self::try_from(time.and_utc().timestamp())
    }
}

/// The one text form, `YYYY-MM-DDThh:mm:ssZ`.
impl fmt::Display for VersionTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The range of the type is inside chrono's, so there is always a time.
        let time = DateTime::from_timestamp(self.0, 0).ok_or(fmt::Error)?;
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            time.year(),
            time.month(),
            time.day(),
            time.hour(),
            time.minute(),
            time.second()
        )
    }
}

/// A value that is not a `versionId`.
///
/// Non-exhaustive: the option's rule may grow, so a match outside this crate
/// needs a wildcard arm.
///
/// ```compile_fail
/// use did_btcr2::options::VersionIdError;
/// // Every variant and no wildcard arm: refused outside this crate.
/// fn arm(value: &VersionIdError) -> u8 {
///     match value {
///         VersionIdError::Form => 0,
///         VersionIdError::OutOfRange => 1,
///     }
/// }
/// ```
///
/// ```
/// use did_btcr2::options::VersionIdError;
/// // The same match with the wildcard arm compiles.
/// fn arm(value: &VersionIdError) -> u8 {
///     match value {
///         VersionIdError::Form => 0,
///         VersionIdError::OutOfRange => 1,
///         _ => 2,
///     }
/// }
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, onlyerror::Error)]
pub enum VersionIdError {
    /// The text is empty, starts with `0`, or holds something other than
    /// ASCII digits.
    #[error("versionId must be a string of ASCII digits that does not start with 0")]
    Form,

    /// The number is zero or above 2^53 - 1.
    #[error("versionId must be from 1 to 2^53 - 1")]
    OutOfRange,
}

/// A value that is not a `minConf`.
///
/// Non-exhaustive: the option's rule may grow, so a match outside this crate
/// needs a wildcard arm.
///
/// ```compile_fail
/// use did_btcr2::options::MinConfError;
/// // Every variant and no wildcard arm: refused outside this crate.
/// fn arm(value: &MinConfError) -> u8 {
///     match value {
///         MinConfError::Form => 0,
///         MinConfError::OutOfRange => 1,
///     }
/// }
/// ```
///
/// ```
/// use did_btcr2::options::MinConfError;
/// // The same match with the wildcard arm compiles.
/// fn arm(value: &MinConfError) -> u8 {
///     match value {
///         MinConfError::Form => 0,
///         MinConfError::OutOfRange => 1,
///         _ => 2,
///     }
/// }
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, onlyerror::Error)]
pub enum MinConfError {
    /// The text is empty, starts with `0`, or holds something other than
    /// ASCII digits; or the JSON value is a number with a fraction, or neither
    /// a string nor a number.
    #[error(
        "minConf must be a string of ASCII digits that does not start with 0, or a JSON number with an integer value"
    )]
    Form,

    /// The number is below 1 or above 2^53 - 1.
    #[error("minConf must be from 1 to 2^53 - 1")]
    OutOfRange,
}

/// A value that is not a `versionTime`.
///
/// Non-exhaustive: the option's rule may grow, so a match outside this crate
/// needs a wildcard arm.
///
/// ```compile_fail
/// use did_btcr2::options::VersionTimeError;
/// // Every variant and no wildcard arm: refused outside this crate.
/// fn arm(value: &VersionTimeError) -> u8 {
///     match value {
///         VersionTimeError::Form => 0,
///         VersionTimeError::NoSuchTime => 1,
///         VersionTimeError::OutOfRange => 2,
///     }
/// }
/// ```
///
/// ```
/// use did_btcr2::options::VersionTimeError;
/// // The same match with the wildcard arm compiles.
/// fn arm(value: &VersionTimeError) -> u8 {
///     match value {
///         VersionTimeError::Form => 0,
///         VersionTimeError::NoSuchTime => 1,
///         VersionTimeError::OutOfRange => 2,
///         _ => 3,
///     }
/// }
/// ```
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, onlyerror::Error)]
pub enum VersionTimeError {
    /// The text does not have the form `YYYY-MM-DDThh:mm:ssZ`.
    #[error("versionTime must have the form YYYY-MM-DDThh:mm:ssZ")]
    Form,

    /// The text has the form and names no time: a day its month does not
    /// have, hour 24, minute 60 or second 60.
    #[error("versionTime names a date or time that does not exist")]
    NoSuchTime,

    /// Unix seconds before the year 0000 or after the year 9999. A text of
    /// the right form cannot name such a time.
    #[error("versionTime must be in the years 0000 to 9999")]
    OutOfRange,
}

/// `INVALID_OPTIONS`: "if a provided option does not follow its entry"
/// (did-btcr2/src/operations/resolve.md:29). The detail is the whole message,
/// so there is no source.
impl From<VersionIdError> for Btcr2Error {
    fn from(err: VersionIdError) -> Self {
        Btcr2Error::invalid_options(err.to_string())
    }
}

/// `INVALID_OPTIONS`, as for [`VersionIdError`]
/// (did-btcr2/src/operations/resolve.md:29).
impl From<MinConfError> for Btcr2Error {
    fn from(err: MinConfError) -> Self {
        Btcr2Error::invalid_options(err.to_string())
    }
}

/// `INVALID_OPTIONS`, as for [`VersionIdError`]
/// (did-btcr2/src/operations/resolve.md:29).
impl From<VersionTimeError> for Btcr2Error {
    fn from(err: VersionTimeError) -> Self {
        Btcr2Error::invalid_options(err.to_string())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;

    /// 100 digits, far past a `u64`.
    const HUNDRED_DIGITS: &str = "1234567890123456789012345678901234567890123456789012345678901234567890123456789012345678901234567890";

    /// Texts the shared integer rule accepts, with their values.
    const INTEGER_TEXTS: [(&str, u64); 5] = [
        ("1", 1),
        ("2", 2),
        ("10", 10),
        ("4294967296", 1 << 32),
        ("9007199254740991", (1 << 53) - 1),
    ];

    /// Texts that break the lexical rule.
    const NOT_INTEGER_TEXTS: [&str; 13] = [
        "", "0", "00", "01", "007", "+1", "-1", " 1", "1 ", "1.0", "1e1", "0x1", "१",
    ];

    /// Texts that follow the lexical rule with a value above the bound.
    const ABOVE_THE_BOUND: [&str; 3] = ["9007199254740992", "18446744073709551616", HUNDRED_DIGITS];

    /// `versionId` is ASCII digits that do not start with `0`, at most
    /// 2^53 - 1 (data-structures.md:344); anything else is `INVALID_OPTIONS`
    /// (resolve.md:29).
    #[test]
    fn version_id_follows_its_lexical_rule() {
        for (text, value) in INTEGER_TEXTS {
            let version: VersionId = text.parse().expect(text);
            assert_eq!(version.get(), value, "{text:?}");
        }
        let form = NOT_INTEGER_TEXTS.map(|text| (text, VersionIdError::Form));
        let above = ABOVE_THE_BOUND.map(|text| (text, VersionIdError::OutOfRange));
        for (text, expected) in form.into_iter().chain(above) {
            let err = text.parse::<VersionId>().expect_err(text);
            assert_eq!(err, expected, "{text:?}");
            let code = Btcr2Error::from(err).code();
            assert_eq!(code, ErrorCode::InvalidOptions, "{text:?}");
        }
    }

    /// The text form of `minConf` follows the rule of `versionId`
    /// (data-structures.md:346).
    #[test]
    fn min_conf_follows_its_lexical_rule() {
        for (text, value) in INTEGER_TEXTS {
            let min_conf: MinConf = text.parse().expect(text);
            assert_eq!(min_conf.get(), value, "{text:?}");
        }
        let form = NOT_INTEGER_TEXTS.map(|text| (text, MinConfError::Form));
        let above = ABOVE_THE_BOUND.map(|text| (text, MinConfError::OutOfRange));
        for (text, expected) in form.into_iter().chain(above) {
            let err = text.parse::<MinConf>().expect_err(text);
            assert_eq!(err, expected, "{text:?}");
            let code = Btcr2Error::from(err).code();
            assert_eq!(code, ErrorCode::InvalidOptions, "{text:?}");
        }
    }

    /// `minConf` as a JSON value is the string form or a number from 1 to
    /// 2^53 - 1 with an integer value (data-structures.md:346). The rows are
    /// parsed from text, so a build with serde_json's `arbitrary_precision`
    /// sees the number as written and must judge it the same.
    #[test]
    fn min_conf_json_number_needs_an_integer_value() {
        for (json, value) in [
            ("6", 6),
            ("6.0", 6),
            ("0.6e1", 6),
            ("1e1", 10),
            ("1E+1", 10),
            ("4294967296", 1 << 32),
            ("9007199254740991", (1 << 53) - 1),
            ("9007199254740991.0", (1 << 53) - 1),
            ("6.00000000000000000001", 6),
            (r#""6""#, 6),
        ] {
            let parsed: Value = serde_json::from_str(json).expect(json);
            let min_conf = MinConf::from_json_value(&parsed).expect(json);
            assert_eq!(min_conf.get(), value, "{json}");
        }

        for (json, expected) in [
            ("0", MinConfError::OutOfRange),
            ("-0", MinConfError::OutOfRange),
            ("-6", MinConfError::OutOfRange),
            // The range is judged before the fraction.
            ("0.5", MinConfError::OutOfRange),
            ("6.5", MinConfError::Form),
            ("9007199254740992", MinConfError::OutOfRange),
            ("18446744073709551616", MinConfError::OutOfRange),
            // The double nearest to it is 2^53.
            ("9007199254740991.5", MinConfError::OutOfRange),
            (r#""06""#, MinConfError::Form),
            (r#""""#, MinConfError::Form),
            ("null", MinConfError::Form),
            ("true", MinConfError::Form),
            ("[6]", MinConfError::Form),
            ("{}", MinConfError::Form),
        ] {
            let parsed: Value = serde_json::from_str(json).expect(json);
            let err = MinConf::from_json_value(&parsed).expect_err(json);
            assert_eq!(err, expected, "{json}");
            let code = Btcr2Error::from(err).code();
            assert_eq!(code, ErrorCode::InvalidOptions, "{json}");
        }

        // No finite double: the JSON parser refuses it by default, and this
        // type does when `arbitrary_precision` lets it through.
        match serde_json::from_str::<Value>("1e400") {
            Err(e) => assert!(e.to_string().contains("number out of range"), "{e}"),
            Ok(parsed) => assert_eq!(
                MinConf::from_json_value(&parsed),
                Err(MinConfError::OutOfRange)
            ),
        }
    }

    /// `versionTime` is `YYYY-MM-DDThh:mm:ssZ`, naming a time that exists
    /// (data-structures.md:345); anything else is `INVALID_OPTIONS`
    /// (resolve.md:29).
    #[test]
    fn version_time_has_one_form() {
        for (text, seconds) in [
            ("1970-01-01T00:00:00Z", 0),
            ("2026-01-02T03:04:05Z", 1_767_323_045),
            ("0000-01-01T00:00:00Z", FIRST_VERSION_TIME),
            ("0000-02-29T00:00:00Z", FIRST_VERSION_TIME + 59 * 86_400),
            ("2024-02-29T23:59:59Z", 1_709_251_199),
            ("9999-12-31T23:59:59Z", LAST_VERSION_TIME),
        ] {
            let time: VersionTime = text.parse().expect(text);
            assert_eq!(time.unix_seconds(), seconds, "{text:?}");
        }

        let form = [
            "2026-01-02T03:04:05+00:00",
            "2026-01-02T03:04:05-00:00",
            "2026-01-02T03:04:05-07:00",
            "2026-01-02T03:04:05.5Z",
            "2026-01-02T03:04:05.0Z",
            "2026-01-02t03:04:05Z",
            "2026-01-02T03:04:05z",
            "2026-01-02 03:04:05Z",
            "10000-01-01T00:00:00Z",
            "+2026-01-02T03:04:05Z",
            "-0001-01-01T00:00:00Z",
            "2026-1-2T3:4:5Z",
            " 2026-01-02T03:04:05Z",
            "2026-01-02T03:04:05Z ",
            "2026-01-02T03:04:05",
            "",
            // 20 bytes, two of them one character.
            "2026-01-02T03:04:éZ",
            // 20 bytes with a sign where a digit belongs.
            "+026-01-02T03:04:05Z",
        ];
        let no_such_time = [
            "2026-01-02T24:00:00Z",
            "2026-01-02T23:59:60Z",
            "2026-01-02T23:60:00Z",
            "2026-02-29T00:00:00Z",
            "1900-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-00-10T00:00:00Z",
            "2026-01-00T00:00:00Z",
            "2026-04-31T00:00:00Z",
        ];
        assert_eq!(form[16].len(), 20, "the non-ASCII row has the right length");
        let form = form.map(|text| (text, VersionTimeError::Form));
        let no_such_time = no_such_time.map(|text| (text, VersionTimeError::NoSuchTime));
        for (text, expected) in form.into_iter().chain(no_such_time) {
            let err = text.parse::<VersionTime>().expect_err(text);
            assert_eq!(err, expected, "{text:?}");
            let code = Btcr2Error::from(err).code();
            assert_eq!(code, ErrorCode::InvalidOptions, "{text:?}");
        }
    }

    /// A typed value is held to the same range as a parsed one.
    #[test]
    fn typed_option_values_are_range_checked() {
        const MAX: u64 = (1 << 53) - 1;
        for value in [1, MAX] {
            assert_eq!(VersionId::try_from(value).map(VersionId::get), Ok(value));
            assert_eq!(MinConf::try_from(value).map(MinConf::get), Ok(value));
            assert_eq!(MinConf::new(value).map(MinConf::get), Some(value));
        }
        for value in [0, MAX + 1, u64::MAX] {
            assert_eq!(VersionId::try_from(value), Err(VersionIdError::OutOfRange));
            assert_eq!(MinConf::try_from(value), Err(MinConfError::OutOfRange));
            assert_eq!(MinConf::new(value), None);
        }
        for seconds in [-62_167_219_200_i64, 0, 253_402_300_799] {
            let time = VersionTime::try_from(seconds).expect("in range");
            assert_eq!(time.unix_seconds(), seconds);
        }
        for seconds in [i64::MIN, -62_167_219_201, 253_402_300_800, i64::MAX] {
            let err = VersionTime::try_from(seconds).expect_err("out of range");
            assert_eq!(err, VersionTimeError::OutOfRange, "{seconds}");
            assert_eq!(Btcr2Error::from(err).code(), ErrorCode::InvalidOptions);
        }
    }

    /// Each option has one text per value, so an accepted text prints back
    /// unchanged.
    #[test]
    fn option_values_print_the_text_they_parse_from() {
        for (text, _) in INTEGER_TEXTS {
            assert_eq!(text.parse::<VersionId>().unwrap().to_string(), text);
            assert_eq!(text.parse::<MinConf>().unwrap().to_string(), text);
        }
        for text in [
            "0000-01-01T00:00:00Z",
            "0000-02-29T00:00:00Z",
            "0987-06-05T04:03:02Z",
            "1969-12-31T23:59:59Z",
            "2024-02-29T23:59:59Z",
            "2026-01-02T03:04:05Z",
            "9999-12-31T23:59:59Z",
        ] {
            assert_eq!(text.parse::<VersionTime>().unwrap().to_string(), text);
        }
    }

    /// Each refusal states the rule. The text is fixed, so it cannot repeat
    /// the refused value, and it is the whole detail of the converted error,
    /// which has no source.
    #[test]
    fn option_error_messages_name_the_rule_and_no_value() {
        use std::error::Error as _;

        let cases = [
            (
                VersionIdError::Form.to_string(),
                Btcr2Error::from(VersionIdError::Form),
                "versionId must be a string of ASCII digits that does not start with 0",
            ),
            (
                VersionIdError::OutOfRange.to_string(),
                Btcr2Error::from(VersionIdError::OutOfRange),
                "versionId must be from 1 to 2^53 - 1",
            ),
            (
                MinConfError::Form.to_string(),
                Btcr2Error::from(MinConfError::Form),
                "minConf must be a string of ASCII digits that does not start with 0, or a JSON number with an integer value",
            ),
            (
                MinConfError::OutOfRange.to_string(),
                Btcr2Error::from(MinConfError::OutOfRange),
                "minConf must be from 1 to 2^53 - 1",
            ),
            (
                VersionTimeError::Form.to_string(),
                Btcr2Error::from(VersionTimeError::Form),
                "versionTime must have the form YYYY-MM-DDThh:mm:ssZ",
            ),
            (
                VersionTimeError::NoSuchTime.to_string(),
                Btcr2Error::from(VersionTimeError::NoSuchTime),
                "versionTime names a date or time that does not exist",
            ),
            (
                VersionTimeError::OutOfRange.to_string(),
                Btcr2Error::from(VersionTimeError::OutOfRange),
                "versionTime must be in the years 0000 to 9999",
            ),
        ];
        for (message, converted, expected) in cases {
            assert_eq!(message, expected);
            assert_eq!(converted.code(), ErrorCode::InvalidOptions, "{expected}");
            assert_eq!(converted.detail(), expected);
            assert!(converted.source().is_none(), "{expected}");
        }
    }
}
