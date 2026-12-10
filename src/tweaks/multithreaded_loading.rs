use std::{
    ptr,
    sync::{
        atomic::{AtomicPtr, Ordering},
        Mutex, PoisonError,
    },
    thread::JoinHandle,
};

use anyhow::Context;
use retour::GenericDetour;

use crate::game::{aob, is_no_matches};

use super::{Defaults, Tweak, TweakConfig};

type LoadRomFn = extern "system" fn(*mut (), *mut (), usize, *mut ());
type LoadSaveFn = extern "system" fn(*mut (), *mut (), *mut (), *mut (), *mut ());

const MULTITHREADED_LOADING_DEFAULTS: Defaults<bool> = Defaults::new(false, false);

static LOAD_ROM_FN: AtomicPtr<()> = AtomicPtr::new(ptr::null_mut());
static LOAD_SAVE_FN: AtomicPtr<()> = AtomicPtr::new(ptr::null_mut());
static LOAD_ROM_THREAD: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);

pub struct MultithreadedLoadingTweak;

impl TweakConfig for MultithreadedLoadingTweak {
    const CONFIG_ID: &'static str = "multithreaded_loading_tweak";
}

impl Tweak for MultithreadedLoadingTweak {
    #[allow(clippy::too_many_lines)]
    fn new(builder: &mut super::TweakBuilder) -> anyhow::Result<Self>
    where
        Self: Sized,
    {
        builder.set_category(Some("Performance"));

        // --- multithreaded loading

        // move load_rom call to another thread
        // kind of a wildly unsafe change but I haven't had any issues with it so far
        // note that subdividing this further (ie. load_audio on another thread) DID lead to issues when exiting a world
        let load_rom_detour = unsafe {
            extern "system" fn hook(
                param_1: *mut (),
                param_2: *mut (),
                param_3: usize,
                param_4: *mut (),
            ) {
                unsafe {
                    let load_rom_ptr = LOAD_ROM_FN.load(Ordering::Acquire);
                    if load_rom_ptr.is_null() {
                        hudhook::tracing::error!("load_rom pointer is not set");
                        return;
                    }
                    let load_rom: LoadRomFn =
                        std::mem::transmute::<*mut (), LoadRomFn>(load_rom_ptr);
                    let args = (
                        param_1 as usize,
                        param_2 as usize,
                        param_3,
                        param_4 as usize,
                    );

                    // A failed spawn must not take the game down; fall back to the
                    // synchronous call.
                    match std::thread::Builder::new()
                        .name("load_rom".to_owned())
                        .spawn(move || {
                            load_rom(
                                args.0 as *mut (),
                                args.1 as *mut (),
                                args.2,
                                args.3 as *mut (),
                            );
                        }) {
                        Ok(thread) => {
                            *LOAD_ROM_THREAD
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner) = Some(thread);
                        },
                        Err(_) => {
                            load_rom(
                                args.0 as *mut (),
                                args.1 as *mut (),
                                args.2,
                                args.3 as *mut (),
                            );
                        },
                    }
                }
            }

            let load_rom_fn_addr = builder
                .find(&aob::LOAD_ROM)
                .context("Error finding load_rom fn addr")?;

            let det = GenericDetour::new(
                std::mem::transmute::<usize, LoadRomFn>(load_rom_fn_addr),
                hook,
            )
            .context("Failed to detour load_rom fn")?;

            LOAD_ROM_FN.store(
                std::ptr::from_ref(det.trampoline()).cast_mut(),
                Ordering::Release,
            );

            det
        };

        // join load_rom thread later on in loading to make sure we don't finish out of order
        let load_save_detour = unsafe {
            extern "system" fn hook(
                param_1: *mut (),
                param_2: *mut (),
                param_3: *mut (),
                param_4: *mut (),
                param_5: *mut (),
            ) {
                unsafe {
                    let load_save_ptr = LOAD_SAVE_FN.load(Ordering::Acquire);
                    if load_save_ptr.is_null() {
                        hudhook::tracing::error!("load_save pointer is not set");
                        return;
                    }
                    let load_save: LoadSaveFn =
                        std::mem::transmute::<*mut (), LoadSaveFn>(load_save_ptr);
                    load_save(param_1, param_2, param_3, param_4, param_5);
                    if let Some(handle) = LOAD_ROM_THREAD
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .take()
                    {
                        // If the loading thread panicked there is no recovery path for it
                        // here; the game is already in a bad state. Still, take the
                        // handle so a later load does not join a finished thread twice.
                        if handle.join().is_err() {
                            hudhook::tracing::error!("load_rom thread panicked");
                        }
                    }
                }
            }

            let load_save_fn_addr = builder
                .find(&aob::LOAD_SAVE_1_15_28)
                .or_else(|err| {
                    if !is_no_matches(&err) {
                        return Err(err);
                    }
                    builder.find(&aob::LOAD_SAVE_LEGACY)
                })
                .context("Error finding load_save fn addr")?;

            let det = GenericDetour::new(
                std::mem::transmute::<usize, LoadSaveFn>(load_save_fn_addr),
                hook,
            )
            .context("Failed to detour load_save fn")?;

            LOAD_SAVE_FN.store(
                std::ptr::from_ref(det.trampoline()).cast_mut(),
                Ordering::Release,
            );

            det
        };

        builder
            .toggle("Multithreaded Loading (experimental)", MULTITHREADED_LOADING_DEFAULTS)
            .tooltip("EXPERIMENTAL!\nSplits asset loading into a separate thread, reducing world load time by ~40%.\nI haven't had any issues using this but I wouldn't be suprised if there are unknown edge cases.")
            .config_key("multithreaded_loading")
            .detour(load_rom_detour, false)
            .detour(load_save_detour, false)
            .build()?;

        Ok(Self)
    }
}
