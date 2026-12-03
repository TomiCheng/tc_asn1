// The standard DecodeInner, Decode, Tagged and Encode: only the type's own TAG
macro_rules! universal_type {
    ($name:ty) => {
        impl crate::DecodeInner for $name {
            fn decode_inner_from_reader<R: std::io::Read>(
                reader: &mut crate::Asn1Reader<R>,
                context: &mut crate::DecodingContext,
            ) -> std::io::Result<Self> {
                crate::traits::decode_inner::expect_tag(reader, Self::TAG, context)?;
                <Self as crate::DecodeContent>::decode_content_from_reader(reader, context)
            }
        }

        impl crate::Decode for $name {}

        impl crate::Tagged for $name {
            const TAG: &'static [u8] = <$name>::TAG;
        }

        impl crate::Encode for $name {
            fn encoded_len(&self, rules: &crate::EncodingOptions) -> u64 {
                crate::EncodeTagged::encoded_len_tagged(self, Self::TAG, rules)
            }

            fn encode_to_writer<W: std::io::Write>(
                &self,
                rules: &crate::EncodingOptions,
                out: &mut crate::Asn1Writer<W>,
            ) -> std::io::Result<()> {
                crate::EncodeTagged::encode_tagged_to_writer(self, Self::TAG, rules, out)
            }
        }
    };
}

pub(crate) use universal_type;
