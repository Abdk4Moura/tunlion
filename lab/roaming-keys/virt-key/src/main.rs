//! A software FIDO2 security key on a Linux hidraw device, for tests.
//!
//! Nitrokey's fido-authenticator (trussed virt, RAM storage) answers CTAPHID
//! packets; this program creates a UHID device with the FIDO report
//! descriptor and moves 64-byte packets between the kernel and the
//! authenticator. A touch is the file `touch` appearing in the directory
//! given as the first argument (default: the current directory), so a test
//! or a person in another terminal decides when the key is touched:
//!
//!     sudo virt-key /tmp/vk &      # then, when asked: touch /tmp/vk/touch
//!
//! The authenticator setup is adapted from libwebauthn-tests (src/virt), itself
//! from fido-authenticator's tests; pipe.rs is from usbd-ctaphid. Both are
//! Apache-2.0 OR MIT.

mod pipe;
mod uhid;

use std::path::PathBuf;
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

use ctaphid_dispatch::{Channel, Dispatch, DEFAULT_MESSAGE_SIZE};
use fido_authenticator::{Authenticator, Config, TrussedRequirements, UserPresence};
use littlefs2::path;
use rand::{distributions::Distribution, distributions::Uniform, RngCore as _};
use trussed::backend::BackendId;
use trussed::platform::Platform as _;
use trussed::store::Store as _;
use trussed::virt::{self, StoreConfig};
use trussed_staging::virt::{BackendIds, Dispatcher};

const ATTESTATION_CERT: &[u8] = include_bytes!("./data/fido-cert.der");
const ATTESTATION_KEY: &[u8] = include_bytes!("./data/fido-key.trussed");

/// The FIDO usage page, one 64-byte input and one 64-byte output report.
const REPORT_DESCRIPTOR: [u8; 34] = [
    0x06, 0xD0, 0xF1, 0x09, 0x01, 0xA1, 0x01, // usage page FIDO, CTAPHID, collection
    0x09, 0x20, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x40, 0x81, 0x02, // data in
    0x09, 0x21, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91, 0x02, // data out
    0xC0,
];

/// CTAPHID error codes the pipe sends.
#[derive(Clone, Copy, Debug)]
pub enum CtapError {
    InvalidCommand = 0x01,
    InvalidLength = 0x03,
    InvalidSeq = 0x04,
    ChannelBusy = 0x06,
    InvalidChannel = 0x0B,
}

impl From<CtapError> for u8 {
    fn from(e: CtapError) -> u8 {
        e as u8
    }
}

static TOUCH_DIR: OnceLock<PathBuf> = OnceLock::new();

/// A touch is the file `touch` appearing in TOUCH_DIR within the timeout.
#[derive(Clone, Copy)]
struct TouchFile;

impl UserPresence for TouchFile {
    fn user_present<T: TrussedRequirements>(self, _: &mut T, timeout_ms: u32) -> fido_authenticator::Result<()> {
        let flag = TOUCH_DIR.get().expect("set in main").join("touch");
        eprintln!("virt-key: waiting for a touch ({} ms)", timeout_ms);
        let deadline = Instant::now() + Duration::from_millis(u64::from(timeout_ms));
        while Instant::now() < deadline {
            if std::fs::remove_file(&flag).is_ok() {
                eprintln!("virt-key: touched");
                return Ok(());
            }
            thread::sleep(Duration::from_millis(20));
        }
        eprintln!("virt-key: no touch");
        Err(fido_authenticator::Error::UserActionTimeout)
    }
}

fn main() {
    let dir = std::env::args().nth(1).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    std::fs::create_dir_all(&dir).expect("touch directory");
    let _ = std::fs::remove_file(dir.join("touch"));
    TOUCH_DIR.set(dir).expect("once");

    let mut uhid = uhid::Device::create("tunlion virtual security key", 0x20a0, 0x42b2, &REPORT_DESCRIPTOR)
        .expect("open /dev/uhid (needs root)");
    eprintln!("virt-key: ready");

    virt::with_platform(StoreConfig::ram(), |mut platform| {
        // virt starts from a fixed seed: move it.
        let n = Uniform::from(0..64).sample(&mut rand::thread_rng());
        for _ in 0..n {
            platform.rng().next_u32();
        }
        let store = platform.store();
        let ifs = store.ifs();
        ifs.create_dir_all(path!("fido/x5c")).unwrap();
        ifs.create_dir_all(path!("fido/sec")).unwrap();
        ifs.write(path!("fido/x5c/00"), ATTESTATION_CERT).unwrap();
        ifs.write(path!("fido/sec/00"), ATTESTATION_KEY).unwrap();
        platform.run_client_with_backends(
            "fido",
            Dispatcher::default(),
            &[BackendId::Custom(BackendIds::StagingBackend), BackendId::Core],
            |client| {
                let mut authenticator = Authenticator::new(
                    client,
                    TouchFile,
                    Config {
                        max_msg_size: 1200,
                        skip_up_timeout: None,
                        max_resident_credential_count: Some(10),
                        large_blobs: None,
                        nfc_transport: false,
                    },
                );
                let channel = Channel::<DEFAULT_MESSAGE_SIZE>::new();
                let (rq, rp) = channel.split().unwrap();
                let mut dispatch = Dispatch::new(rp);
                let mut pipe = pipe::Pipe::<DEFAULT_MESSAGE_SIZE>::new(rq);
                serve(&mut uhid, &mut pipe, || {
                    dispatch.poll(&mut [&mut authenticator]);
                });
            },
        );
    });
}

/// Move packets until the kernel stops the device. One thread: the UHID fd
/// is non-blocking, and the dispatcher is polled between packets.
fn serve(uhid: &mut uhid::Device, pipe: &mut pipe::Pipe<'_, DEFAULT_MESSAGE_SIZE>, mut poll: impl FnMut()) {
    loop {
        let mut idle = true;
        match uhid.read().expect("uhid read") {
            Some(uhid::Event::Output(data)) => {
                idle = false;
                // hidraw writes may carry the report number (0) first, and a
                // short write is padded: the pipe takes exactly one packet.
                let body = if data.len() > 64 && data[0] == 0 { &data[1..] } else { &data[..] };
                // The pipe takes the report number (0) and one 64-byte packet.
                let mut packet = [0u8; 65];
                let n = body.len().min(64);
                packet[1..1 + n].copy_from_slice(&body[..n]);
                if body.len() != 64 {
                    eprintln!("virt-key: output report of {} bytes", data.len());
                }
                pipe.push(&packet);
            }
            Some(uhid::Event::Stop) => return,
            Some(uhid::Event::Other) | None => {}
        }
        poll();
        while let Some(response) = pipe.pop() {
            idle = false;
            uhid.input(&response).expect("uhid write");
        }
        if idle {
            thread::sleep(Duration::from_millis(1));
        }
    }
}
