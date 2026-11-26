//! One lenient standard-alphabet base64 decoder, for input people and platforms hand-edit: an HTTP
//! Basic credential, an `RSA_PRIVATE_KEY` environment variable. It accepts padded and unpadded
//! input and ignores non-zero trailing bits, as the hand-written decoders it replaced did
//! (Wave 4, K1). The error says nothing about the input: it may be a secret.

use base64::{
    alphabet,
    engine::{
        general_purpose::GeneralPurpose, general_purpose::GeneralPurposeConfig, DecodePaddingMode,
    },
    Engine,
};

const LENIENT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

/// The input is not standard-alphabet base64. Carries nothing from the input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not valid base64")]
pub struct NotBase64;

/// Decode standard-alphabet base64 (`+` and `/`), padded or not. Whitespace is not skipped:
/// callers that accept wrapped input strip it first.
pub fn decode_standard_lenient(input: &str) -> Result<Vec<u8>, NotBase64> {
    LENIENT.decode(input).map_err(|_| NotBase64)
}

#[cfg(test)]
mod tests {
    use super::decode_standard_lenient;
    use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
    use base64::Engine;

    #[test]
    fn padded_and_unpadded_decode_alike() {
        for raw in ["", "a", "ab", "abc", "abcd", "id:secret/with+chars="] {
            assert_eq!(
                decode_standard_lenient(&STANDARD.encode(raw)).unwrap(),
                raw.as_bytes()
            );
            assert_eq!(
                decode_standard_lenient(&STANDARD_NO_PAD.encode(raw)).unwrap(),
                raw.as_bytes()
            );
        }
    }

    #[test]
    fn trailing_bits_are_ignored_and_junk_is_refused() {
        // "QR" decodes to 'A' with non-zero trailing bits: the old decoders accepted it.
        assert_eq!(decode_standard_lenient("QR").unwrap(), b"A");
        assert!(decode_standard_lenient("!!!not-base64!!!").is_err());
        assert!(
            decode_standard_lenient("ab cd").is_err(),
            "whitespace is the caller's to strip"
        );
        assert!(
            decode_standard_lenient("-_-_").is_err(),
            "the url-safe alphabet is not accepted"
        );
    }
}
