//! The few Linux UHID events this harness needs (linux/uhid.h), written
//! without bindings: struct uhid_event is packed, a u32 type and a union of
//! at most 4376 bytes.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;

const EVENT_SIZE: usize = 4 + 4376;
const UHID_STOP: u32 = 3;
const UHID_OUTPUT: u32 = 6;
const UHID_CREATE2: u32 = 11;
const UHID_INPUT2: u32 = 12;
const BUS_USB: u16 = 3;
const O_NONBLOCK: i32 = 0o4000;

pub enum Event {
    Output(Vec<u8>),
    Stop,
    Other,
}

pub struct Device(File);

impl Device {
    pub fn create(name: &str, vendor: u32, product: u32, descriptor: &[u8]) -> io::Result<Device> {
        let mut file = OpenOptions::new().read(true).write(true).custom_flags(O_NONBLOCK).open("/dev/uhid")?;
        let mut ev = vec![0u8; EVENT_SIZE];
        ev[..4].copy_from_slice(&UHID_CREATE2.to_ne_bytes());
        // create2_req: name[128] phys[64] uniq[64] rd_size u16 bus u16
        // vendor product version country u32, rd_data[4096].
        let n = name.len().min(127);
        ev[4..4 + n].copy_from_slice(&name.as_bytes()[..n]);
        let mut o = 4 + 128 + 64 + 64;
        ev[o..o + 2].copy_from_slice(&(descriptor.len() as u16).to_ne_bytes());
        o += 2;
        ev[o..o + 2].copy_from_slice(&BUS_USB.to_ne_bytes());
        o += 2;
        for v in [vendor, product, 0, 0] {
            ev[o..o + 4].copy_from_slice(&v.to_ne_bytes());
            o += 4;
        }
        ev[o..o + descriptor.len()].copy_from_slice(descriptor);
        file.write_all(&ev)?;
        Ok(Device(file))
    }

    /// One pending event, or None when there is none yet.
    pub fn read(&mut self) -> io::Result<Option<Event>> {
        let mut ev = vec![0u8; EVENT_SIZE];
        match self.0.read(&mut ev) {
            Ok(0) => Ok(None),
            Ok(_) => {
                let kind = u32::from_ne_bytes(ev[..4].try_into().unwrap());
                Ok(Some(match kind {
                    // output_req: data[4096], size u16, rtype u8.
                    UHID_OUTPUT => {
                        let size = u16::from_ne_bytes(ev[4 + 4096..4 + 4098].try_into().unwrap()) as usize;
                        Event::Output(ev[4..4 + size.min(4096)].to_vec())
                    }
                    UHID_STOP => Event::Stop,
                    _ => Event::Other,
                }))
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Send one input report (input2_req: size u16, data[4096]).
    pub fn input(&mut self, data: &[u8]) -> io::Result<()> {
        let mut ev = vec![0u8; EVENT_SIZE];
        ev[..4].copy_from_slice(&UHID_INPUT2.to_ne_bytes());
        ev[4..6].copy_from_slice(&(data.len() as u16).to_ne_bytes());
        ev[6..6 + data.len()].copy_from_slice(data);
        self.0.write_all(&ev)
    }
}
