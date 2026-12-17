use anyhow::Context;

use crate::game::{aob, is_no_matches};

use super::{Defaults, InjectAt, NumberInjection, Tweak, TweakConfig};

const SLEEP_DEFAULTS: Defaults<u8> = Defaults::new(0, 0x0A); // (0x0A == 10)

pub struct MapLagTweak;

impl TweakConfig for MapLagTweak {
    const CONFIG_ID: &'static str = "map_lag_tweak";
}

impl Tweak for MapLagTweak {
    fn new(builder: &mut super::TweakBuilder) -> anyhow::Result<Self>
    where
        Self: Sized,
    {
        builder.set_category(Some("Performance"));

        // 1.15.33 guards the map's Sleep(10) call with a JZ that skips it, so the
        // pattern starts at that JZ and the duration immediate moves 2 bytes in.
        // Older builds matched without the JZ; use that pattern only when the
        // current one has no match.
        let sleep_injection: NumberInjection<u8> = builder
            .number_injection(
                &aob::MAP_SLEEP,
                InjectAt::StartOffset(aob::MAP_SLEEP_MS_OFFSET),
            )
            .or_else(|err| {
                if !is_no_matches(&err) {
                    return Err(err);
                }
                builder
                    .number_injection(
                        &aob::MAP_SLEEP_1_15_28,
                        InjectAt::StartOffset(aob::MAP_SLEEP_1_15_28_MS_OFFSET),
                    )
                    .context("1.15.33 pattern had no match and 1.15.28 fallback failed")
            })
            .context("Error finding Sleep(10) addr")?;

        builder
            .slider(
                "Map Sleep (ms)",
                SLEEP_DEFAULTS,
                0,
                SLEEP_DEFAULTS.vanilla * 2,
            )
            .tooltip("Change the artificial delay in the map screen rendering")
            .config_key("sleep_ms")
            .injection(sleep_injection)
            .build()?;

        Ok(Self)
    }
}
