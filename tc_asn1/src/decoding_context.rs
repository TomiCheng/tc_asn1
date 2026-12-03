use std::io;

use crate::DecodingOptions;

#[derive(Debug)]
pub struct DecodingContext {
    options: DecodingOptions,
    depth: u32,
    is_der: bool,
}

impl DecodingContext {
    pub const fn new(options: DecodingOptions) -> Self {
        Self {
            options,
            depth: 0,
            is_der: false,
        }
    }

    pub const fn new_der(options: DecodingOptions) -> Self {
        Self {
            options,
            depth: 0,
            is_der: true,
        }
    }

    pub const fn options(&self) -> &DecodingOptions {
        &self.options
    }

    pub const fn depth(&self) -> u32 {
        self.depth
    }

    pub const fn is_der(&self) -> bool {
        self.is_der
    }

    pub(crate) fn enter(&mut self) -> io::Result<DepthScope<'_>> {
        if self.depth >= self.options.depth() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "nesting exceeds the depth limit",
            ));
        }
        let parent_depth = self.depth;
        self.depth += 1;
        Ok(DepthScope {
            context: self,
            parent_depth,
        })
    }

    pub fn enter_der(&mut self) -> DerScope<'_> {
        let old_value = self.is_der;
        self.is_der = true;
        DerScope {
            context: self,
            old_value,
        }
    }
}

pub(crate) struct DepthScope<'c> {
    context: &'c mut DecodingContext,
    parent_depth: u32,
}

impl DepthScope<'_> {
    pub(crate) fn context(&mut self) -> &mut DecodingContext {
        self.context
    }
}

impl Drop for DepthScope<'_> {
    fn drop(&mut self) {
        self.context.depth = self.parent_depth;
    }
}

pub struct DerScope<'c> {
    context: &'c mut DecodingContext,
    old_value: bool,
}

impl DerScope<'_> {
    pub fn context(&mut self) -> &mut DecodingContext {
        self.context
    }

    pub fn options(&self) -> &DecodingOptions {
        self.context.options()
    }
}

impl Drop for DerScope<'_> {
    fn drop(&mut self) {
        self.context.is_der = self.old_value;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DecodeContent;
    use crate::universal::Asn1Boolean;

    fn options() -> DecodingOptions {
        DecodingOptions::default()
    }

    #[test]
    fn a_fresh_context_starts_at_depth_zero_with_the_chosen_rules() {
        let ber = DecodingContext::new(options());
        assert_eq!((ber.depth(), ber.is_der()), (0, false));
        let der = DecodingContext::new_der(options());
        assert_eq!((der.depth(), der.is_der()), (0, true));
        assert_eq!(ber.options(), &options());
    }

    #[test]
    fn enter_raises_the_depth_until_the_guard_drops() {
        let mut context = DecodingContext::new(DecodingOptions::new(2, 1024, 16));
        {
            let mut outer = context.enter().unwrap();
            assert_eq!(outer.context().depth(), 1);
            {
                let mut inner = outer.context().enter().unwrap();
                assert_eq!(inner.context().depth(), 2);
                assert!(inner.context().enter().is_err());
                // A failed enter leaves the depth unchanged
                assert_eq!(inner.context().depth(), 2);
            }
            assert_eq!(outer.context().depth(), 1);
        }
        assert_eq!(context.depth(), 0);
    }

    #[test]
    fn the_depth_is_restored_on_the_error_path_too() {
        fn fails_two_levels_down(context: &mut DecodingContext) -> io::Result<()> {
            let mut outer = context.enter()?;
            let _inner = outer.context().enter()?;
            Err(io::ErrorKind::InvalidData.into())
        }
        let mut context = DecodingContext::new(options());
        assert!(fails_two_levels_down(&mut context).is_err());
        assert_eq!(context.depth(), 0);
    }

    #[test]
    fn enter_der_enforces_der_until_the_guard_drops_and_never_relaxes_it() {
        let mut context = DecodingContext::new(options());
        {
            let mut der = context.enter_der();
            assert!(der.context().is_der());
            {
                let nested = der.context().enter_der();
                assert!(nested.options().depth() > 0);
            }
            // The inner guard restores DER, not BER
            assert!(der.context().is_der());
        }
        assert!(!context.is_der());

        let mut already_der = DecodingContext::new_der(options());
        drop(already_der.enter_der());
        assert!(already_der.is_der());
    }

    #[test]
    fn the_der_flag_changes_what_a_decode_accepts() {
        let non_canonical_true = [0x01];
        let mut context = DecodingContext::new(options());
        assert!(Asn1Boolean::decode_content(&non_canonical_true, &mut context).is_ok());
        {
            let mut der = context.enter_der();
            assert!(Asn1Boolean::decode_content(&non_canonical_true, der.context()).is_err());
        }
        assert!(Asn1Boolean::decode_content(&non_canonical_true, &mut context).is_ok());
    }
}
