//! Phone -> host: CTAP2 CBOR responses arriving through the hybrid tunnel
//! (attacker-controlled if the phone or the tunnel is hostile), decoded and
//! turned into the WebAuthn JSON the host sends to the browser. Must never
//! panic. Decoding uses serde_cbor_2::from_slice, which is what
//! libwebauthn's (crate-private) cbor::from_slice calls.
#![no_main]
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use libwebauthn::ops::webauthn::idl::response::WebAuthnIDLResponse;
use libwebauthn::ops::webauthn::{
    GetAssertionRequest, MakeCredentialRequest, OriginValidation, RequestSettings,
};
use libwebauthn::ops::webauthn::related_origins::RelatedOrigins;
use libwebauthn::proto::ctap2::{Ctap2GetAssertionResponse, Ctap2GetInfoResponse, Ctap2MakeCredentialResponse};
use phone_passkeys_host::ceremony::parse_origin;
use phone_passkeys_host::suffix_list::EmbeddedPublicSuffixList;

const CREATE: &str = r#"{"challenge":"AAAAAAAAAAAAAAAAAAAAAA","rp":{"id":"example.com","name":"Example"},
"user":{"id":"dXNlcg","name":"u","displayName":"U"},"pubKeyCredParams":[{"type":"public-key","alg":-7},{"type":"public-key","alg":-257}],
"authenticatorSelection":{"residentKey":"required","userVerification":"required"},"attestation":"none",
"extensions":{"credProps":true,"largeBlob":{"support":"preferred"},"prf":{"eval":{"first":"AAAA"}}}}"#;
const GET: &str = r#"{"challenge":"AAAAAAAAAAAAAAAAAAAAAA","rpId":"example.com","userVerification":"required",
"allowCredentials":[{"type":"public-key","id":"AAAA"}],"extensions":{"largeBlob":{"read":true},"prf":{"eval":{"first":"AAAA"}}}}"#;

struct Requests {
    create: MakeCredentialRequest,
    get: GetAssertionRequest,
}

fn requests() -> &'static Requests {
    static R: OnceLock<Requests> = OnceLock::new();
    R.get_or_init(|| {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let origin = parse_origin("https://example.com", None).unwrap();
        let psl = EmbeddedPublicSuffixList;
        let settings = RequestSettings {
            origin: OriginValidation::Validate { public_suffix_list: &psl, related_origins: RelatedOrigins::Disabled },
        };
        rt.block_on(async {
            Requests {
                create: MakeCredentialRequest::prepare(&origin, CREATE, &settings).await.expect("create options"),
                get: GetAssertionRequest::prepare(&origin, GET, &settings).await.expect("get options"),
            }
        })
    })
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, body)) = data.split_first() else { return };
    let reqs = requests();
    match selector % 3 {
        0 => {
            if let Ok(resp) = serde_cbor_2::from_slice::<Ctap2MakeCredentialResponse>(body) {
                let out = resp.into_make_credential_output(&reqs.create, None, None);
                let _ = out.to_json_value(&reqs.create);
            }
        }
        1 => {
            if let Ok(resp) = serde_cbor_2::from_slice::<Ctap2GetAssertionResponse>(body) {
                let out = resp.into_assertion_output(&reqs.get, None);
                let _ = out.to_json_value(&reqs.get);
            }
        }
        _ => {
            let _ = serde_cbor_2::from_slice::<Ctap2GetInfoResponse>(body);
        }
    }
});
