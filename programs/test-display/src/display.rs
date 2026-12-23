// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! The driver as a client has it (`aspis.display`): one session, and what it
//! answers in a form that outlives the answer.

use aspis_driver::{limit, opts};
use aspis_interfaces::aspis::display::v1 as display;
use aspis_rt::kernel::Eventcount;
use aspis_rt::slots::CSlot;
use aspis_session::{Binder, NotBound, Rt, Session, Want};
use idl_rt::cap::CapArg;
use idl_rt::channel::WithCaps;
use idl_rt::error::{CallError, RpcError};
use idl_rt::kernel::Slot;
use idl_rt::view::{Seq, Str, Unknown};

use display::errors::Error;
use display::methods;
pub use display::types::{PixelFormat, Rect};

/// The one output.
pub const OUTPUT: u32 = 0;

/// Why a call did nothing, or not all of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    AlreadyClaimed,
    NotClaimed,
    BadBuffer,
    /// With the most that the driver takes.
    TooManyBuffers(u32),
    NoSuchBuffer,
    BadDamage,
    NotSupported,
    OutputGone,
    BufferLost,
    /// The session has no right to the method.
    NotGranted,
    /// The session is over, or nobody answered.
    Gone,
}

impl Why {
    /// Any other answer is this test's own mistake, or the driver's.
    fn of(e: CallError<'_, Error<'_>>) -> Why {
        match (e.app(), e.rpc()) {
            (Some(Error::AlreadyClaimed(_)), _) => Why::AlreadyClaimed,
            (Some(Error::NotClaimed(_)), _) => Why::NotClaimed,
            (Some(Error::BadBuffer(_)), _) => Why::BadBuffer,
            (Some(Error::TooManyBuffers(d)), _) => Why::TooManyBuffers(d.maximum),
            (Some(Error::NoSuchBuffer(_)), _) => Why::NoSuchBuffer,
            (Some(Error::BadDamage(_)), _) => Why::BadDamage,
            (Some(Error::NotSupported(_)), _) => Why::NotSupported,
            (Some(Error::OutputGone(_)), _) => Why::OutputGone,
            (Some(Error::BufferLost(_)), _) => Why::BufferLost,
            (_, Some(RpcError::MethodNotGranted(_))) => Why::NotGranted,
            (
                _,
                Some(
                    RpcError::SessionEnded(_)
                    | RpcError::Unreachable(_)
                    | RpcError::Indeterminate(_)
                    | RpcError::DeadlinePassed(_)
                    | RpcError::Canceled(_),
                ),
            ) => Why::Gone,
            _ => panic!("an answer that nothing here can cause: {e:?}"),
        }
    }
}

/// What a claim says of the kernel's console.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Console {
    pub rows: u32,
    pub columns: u32,
    pub first_row: u32,
    pub cell_width: u32,
    pub cell_height: u32,
}

/// The output's eventcounts.
pub struct Points {
    pub released: Eventcount,
    pub presented: Eventcount,
}

fn unknown() -> Unknown<'static> {
    Unknown::default()
}

pub struct Display<'c> {
    client: display::Client<Session<'c, Rt>>,
}

impl<'c> Display<'c> {
    /// A session with the methods of these groups, or with all:
    /// [`Why::NotGranted`] when the grant has less.
    pub fn bind(binder: &mut Binder<'c, Rt>, groups: Option<&[&str]>) -> Result<Display<'c>, Why> {
        let mut names = [const { Str::Borrowed("") }; 3];
        let groups = groups.map(|g| {
            let names = &mut names[..g.len()];
            for (to, name) in names.iter_mut().zip(g) {
                *to = Str::Borrowed(name);
            }
            &*names
        });
        let want = Want {
            groups,
            ..Want::all(&display::META, "test-display")
        };
        match binder.bind(&want, limit()) {
            Ok(channel) => {
                let client = display::Client { channel };
                Ok(Display { client })
            }
            // What the grant doesn't allow isn't there for whoever holds it.
            Err(NotBound::Call(e))
                if matches!(
                    e.rpc(),
                    Some(RpcError::BindRefused(_) | RpcError::NoSuchObject(_))
                ) =>
            {
                Err(Why::NotGranted)
            }
            Err(NotBound::Call(_)) => Err(Why::Gone),
            Err(e) => panic!("bind: {e:?}"),
        }
    }

    /// The same with all methods, from a driver that is there.
    pub fn open(binder: &mut Binder<'c, Rt>) -> Display<'c> {
        match Display::bind(binder, None) {
            Ok(d) => d,
            Err(e) => panic!("no session: {e:?}"),
        }
    }

    /// Ends the session, and says whether the driver heard it.
    pub fn close(mut self) -> bool {
        self.client.channel.close_now()
    }

    /// The only output: its width, its height and its format.
    pub fn output(&mut self) -> Result<(u32, u32, PixelFormat), Why> {
        let request = methods::outputs::Request {
            unknown_: unknown(),
        };
        let r = self.client.outputs(&opts(), request).map_err(Why::of)?;
        let mut all = r.outputs.iter();
        match (all.next(), all.next()) {
            (Some(o), None) if o.number == OUTPUT => Ok((o.width, o.height, o.format)),
            _ => panic!("not one output"),
        }
    }

    pub fn claim(&mut self) -> Result<Option<Console>, Why> {
        let request = methods::claim::Request {
            output: OUTPUT,
            unknown_: unknown(),
        };
        let r = self.client.claim(&opts(), request).map_err(Why::of)?;
        Ok(r.console.map(|c| Console {
            rows: c.rows,
            columns: c.columns,
            first_row: c.first_row,
            cell_width: c.cell_width,
            cell_height: c.cell_height,
        }))
    }

    /// The buffer's ID. The driver gets a copy of the capability.
    pub fn import(
        &mut self,
        memory: &CSlot,
        format: PixelFormat,
        (width, height, stride): (u32, u32, u32),
    ) -> Result<u32, Why> {
        let request = methods::import_buffer::Request {
            memory: CapArg::Share(memory),
            format,
            width,
            height,
            stride,
            unknown_: unknown(),
        };
        let r = self.client.import_buffer(&opts(), request);
        r.map(|r| r.buffer).map_err(Why::of)
    }

    pub fn drop_buffer(&mut self, buffer: u32) -> Result<(), Why> {
        let request = methods::drop_buffer::Request {
            buffer,
            unknown_: unknown(),
        };
        let r = self.client.drop_buffer(&opts(), request);
        r.map(drop).map_err(Why::of)
    }

    /// The frame's number.
    pub fn present(&mut self, buffer: u32, damage: &[Rect]) -> Result<u64, Why> {
        let request = methods::present::Request {
            output: OUTPUT,
            buffer,
            damage: Seq::Slice(damage),
            unknown_: unknown(),
        };
        let r = self.client.present(&opts(), request);
        r.map(|r| r.frame).map_err(Why::of)
    }

    pub fn points(&mut self) -> Result<Points, Why> {
        let request = methods::points::Request {
            output: OUTPUT,
            unknown_: unknown(),
        };
        let r = self.client.points(&opts(), request).map_err(Why::of)?;
        let WithCaps { reply, mut caps } = r;
        let (released, presented) = (caps.take(reply.released), caps.take(reply.presented));
        let count = |s: Option<CSlot>| match s {
            Some(s) => Eventcount::from(Slot(s.address)),
            None => panic!("a point without its capability"),
        };
        Ok(Points {
            released: count(released),
            presented: count(presented),
        })
    }

    pub fn set_mode(&mut self, width: u32, height: u32) -> Result<(), Why> {
        let request = methods::set_mode::Request {
            output: OUTPUT,
            width,
            height,
            refresh_millihertz: None,
            unknown_: unknown(),
        };
        let r = self.client.set_mode(&opts(), request);
        r.map(drop).map_err(Why::of)
    }

    pub fn flip(&mut self, buffer: u32) -> Result<(), Why> {
        let request = methods::flip::Request {
            output: OUTPUT,
            buffer,
            unknown_: unknown(),
        };
        let r = self.client.flip(&opts(), request);
        r.map(drop).map_err(Why::of)
    }
}
