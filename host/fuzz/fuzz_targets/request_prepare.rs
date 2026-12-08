//! Page-controlled WebAuthn options + browser-supplied origin -> libwebauthn
//! request preparation, exactly as the host calls it (embedded Public Suffix
//! List, related origins off so nothing touches the network).
//!
//! Besides "no panic", it checks the security property the origin check
//! exists for: a prepared request's rp.id must be the origin's host or a
//! parent domain of it, and the clientDataJSON must carry the real origin
//! and the right type.
#![no_main]
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use libwebauthn::ops::webauthn::related_origins::RelatedOrigins;
use libwebauthn::ops::webauthn::{
    GetAssertionRequest, MakeCredentialRequest, OriginValidation, RequestSettings,
};
use phone_passkeys_host::ceremony::parse_origin;
use phone_passkeys_host::suffix_list::EmbeddedPublicSuffixList;

const ORIGINS: &[&str] = &[
    "https://example.com",
    "https://login.example.com",
    "https://example.co.uk",
    "https://xn--bcher-kva.example",
    "http://localhost:8080",
    "https://github.io",
    "https://user.github.io",
    "https://127.0.0.1",
];

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| tokio::runtime::Builder::new_current_thread().build().unwrap())
}

fn host_of(origin: &str) -> String {
    url::Url::parse(origin).ok().and_then(|u| u.host_str().map(str::to_ascii_lowercase)).unwrap_or_default()
}

fn check(origin: &str, rp_id: &str, client_data: &str, expected_type: &str) {
    let host = host_of(origin);
    let rp = rp_id.to_ascii_lowercase();
    assert!(
        host == rp || host.ends_with(&format!(".{rp}")),
        "rp.id {rp_id:?} accepted for origin {origin:?}"
    );
    let cd: serde_json::Value = serde_json::from_str(client_data).expect("clientDataJSON is JSON");
    assert_eq!(cd["type"], expected_type);
    let expected_origin = url::Url::parse(origin).unwrap().origin().ascii_serialization();
    assert_eq!(cd["origin"].as_str(), Some(expected_origin.as_str()), "clientDataJSON origin");
}

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 {
        return;
    }
    let create = data[0] & 1 == 1;
    let cross = data[0] & 2 == 2;
    let origin = ORIGINS[data[1] as usize % ORIGINS.len()];
    let top = if cross { Some(ORIGINS[(data[1] as usize / 8) % ORIGINS.len()]) } else { None };
    let Ok(options) = std::str::from_utf8(&data[2..]) else { return };

    let Ok(request_origin) = parse_origin(origin, top) else { return };
    let psl = EmbeddedPublicSuffixList;
    let settings = RequestSettings {
        origin: OriginValidation::Validate { public_suffix_list: &psl, related_origins: RelatedOrigins::Disabled },
    };
    runtime().block_on(async {
        if create {
            if let Ok(r) = MakeCredentialRequest::prepare(&request_origin, options, &settings).await {
                check(origin, &r.relying_party.id, &r.client_data_json(), "webauthn.create");
                let _ = format!("{r:?}");
            }
        } else if let Ok(r) = GetAssertionRequest::prepare(&request_origin, options, &settings).await {
            check(origin, &r.relying_party_id, &r.client_data_json(), "webauthn.get");
            let _ = format!("{r:?}");
        }
    });
});
