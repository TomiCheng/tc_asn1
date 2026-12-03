use crate::{EncodingType, LengthForm};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncodingOptions {
    encoding_type: EncodingType,
}

impl EncodingOptions {
    pub const BER: Self = Self::new(EncodingType::Ber(LengthForm::Definite));
    pub const CER: Self = Self::new(EncodingType::Cer);
    pub const DER: Self = Self::new(EncodingType::Der);

    pub const fn new(encoding_type: EncodingType) -> Self {
        Self { encoding_type }
    }

    pub const fn encoding_type(&self) -> EncodingType {
        self.encoding_type
    }

    pub const fn is_canonical(&self) -> bool {
        self.encoding_type.is_canonical()
    }
}

#[cfg(test)]
mod tests {
    use super::EncodingOptions;
    use crate::{EncodingType, LengthForm};

    #[test]
    fn the_constants_are_the_three_usual_rule_sets() {
        assert_eq!(
            EncodingOptions::BER.encoding_type(),
            EncodingType::Ber(LengthForm::Definite)
        );
        assert_eq!(EncodingOptions::CER.encoding_type(), EncodingType::Cer);
        assert_eq!(EncodingOptions::DER.encoding_type(), EncodingType::Der);
        assert!(!EncodingOptions::BER.is_canonical());
        assert!(EncodingOptions::CER.is_canonical());
        assert!(EncodingOptions::DER.is_canonical());
        assert_eq!(
            EncodingOptions::new(EncodingType::Der),
            EncodingOptions::DER
        );
    }
}
