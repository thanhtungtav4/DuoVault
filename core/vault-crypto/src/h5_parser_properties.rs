//! Direct properties for raw/internal readers that the outer fuzz route can
//! otherwise reject on authentication before reaching. No new dependency.
use crate::codec::{Reader, Writer};
use crate::file::FileContext;
use crate::h5_exposure::{device, scope};
use crate::keys::{ContainerKey, Secret};
use crate::slots::DeviceWrapKey;
use crate::{ContainerKind, Scope};
use proptest::prelude::*;
use proptest::test_runner::RngSeed;

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, rng_seed: RngSeed::Fixed(0x74a2_3318), failure_persistence: None, ..ProptestConfig::default() })]
    #[test]
    fn h5_raw_key_import_lengths(bytes in prop::collection::vec(any::<u8>(),0..96)) {
        let s=scope(ContainerKind::Vault,1,1);
        let wrap=DeviceWrapKey::from_hardware(device(1),&bytes);
        let raw=Secret::from_slice(&bytes);let container=ContainerKey::from_slice(s,&bytes);
        prop_assert_eq!(wrap.is_ok(),bytes.len()==32);prop_assert_eq!(raw.is_ok(),bytes.len()==32);prop_assert_eq!(container.is_ok(),bytes.len()==32);
        if let (Ok(wrap),Ok(raw),Ok(container))=(wrap,raw,container) {
            // Don't print material even on failed assertion.
            prop_assert!(wrap.expose_for_hardware().as_slice()==bytes.as_slice());
            prop_assert!(raw.expose().as_slice()==bytes.as_slice());
            prop_assert!(container.expose().as_slice()==bytes.as_slice());
            prop_assert_eq!(container.scope(),s);
        }
    }
    #[test]
    fn h5_context_structural_roundtrips(tag in 0..=4u8, container in prop_oneof![Just([0;16]),any::<[u8;16]>()],epoch in prop_oneof![Just(0),any::<u64>()],file in prop_oneof![Just([0;16]),any::<[u8;16]>()],version in any::<u64>(),kind in 0..=5u8) {
        let mut writer=Writer::default();writer.u8(tag).bytes(&container).u64(epoch);
        let context_ok=matches!(tag,1|2)&&container!=[0;16]&&epoch>0;
        let mut reader=Reader::new(writer.as_slice());let parsed=Scope::decode(&mut reader).and_then(|value|{reader.end()?;Ok(value)});
        prop_assert_eq!(parsed.is_ok(),context_ok);
        if let Ok(value)=parsed {let mut encoded=Writer::default();value.encode(&mut encoded);prop_assert_eq!(encoded.as_slice(),writer.as_slice());}
        writer.bytes(&file).u64(version).u8(kind);
        let mut reader=Reader::new(writer.as_slice());let parsed=FileContext::decode(&mut reader).and_then(|value|{reader.end()?;Ok(value)});
        prop_assert_eq!(parsed.is_ok(),context_ok&&file!=[0;16]&&matches!(kind,1..=3));
        // FileContext decoder is a structural reader; object_version semantics
        // are not inferred from mere parse success.
        if let Ok(value)=parsed{let mut encoded=Writer::default();value.encode(&mut encoded);prop_assert_eq!(encoded.as_slice(),writer.as_slice());}
    }
}
