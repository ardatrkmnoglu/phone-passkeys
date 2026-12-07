# Local patch to btleplug 0.11.8

Upstream: https://crates.io/crates/btleplug/0.11.8 (MIT/Apache-2.0/BSD-3-Clause)

One change, in `src/bluez/adapter.rs` `start_scan()`: the BlueZ discovery
filter uses `Transport::Le` instead of `Transport::Auto`.

With `Auto`, BlueZ runs interleaved discovery (LE scan alternating with a
BR/EDR inquiry) on controllers that cannot do both simultaneously, so the
phone's hybrid (caBLE) advertisement may only be seen after the inquiry
window ends. The host only ever scans for that advertisement, so classic
discovery is unnecessary.
