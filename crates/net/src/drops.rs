// SPDX-FileCopyrightText: 2026 Nicole Roy
// SPDX-License-Identifier: MPL-2.0

//! Why a frame is dropped, and how often.

/// Declares an enum of reasons with its list and names, so that they can't
/// drift apart, and the type that counts them. A reason with an `if` is there
/// only if that is so.
macro_rules! reasons {
    (
        $(#[$em:meta])* pub enum $Reason:ident;
        $(#[$cm:meta])* pub struct $Counters:ident;
        $($(#[$m:meta])* $variant:ident => $name:literal $(if $c:meta)?,)+
    ) => {
        $(#[$em])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
        pub enum $Reason {
            $($(#[$m])* $(#[cfg($c)])? $variant,)+
        }

        impl $Reason {
            /// Every reason, in order.
            pub const ALL: &[Self] = &[$($(#[cfg($c)])? Self::$variant,)+];

            /// Every reason's name, in the same order.
            pub const NAMES: &[&'static str] = &[$($(#[cfg($c)])? $name,)+];

            /// Its name, for a log or a test.
            pub const fn name(self) -> &'static str {
                match self {
                    $($(#[cfg($c)])? Self::$variant => $name,)+
                }
            }
        }

        $(#[$cm])*
        #[derive(Clone, PartialEq, Eq, Debug)]
        pub struct $Counters([u32; $Reason::ALL.len()]);

        impl $Counters {
            /// All zero.
            pub const fn new() -> Self {
                Self([0; $Reason::ALL.len()])
            }

            /// Counts one more.
            pub fn add(&mut self, why: $Reason) {
                // A reason's number is its place in the list.
                if let Some(n) = self.0.get_mut(why as usize) {
                    *n = n.saturating_add(1);
                }
            }

            /// The count for one reason.
            pub fn get(&self, why: $Reason) -> u32 {
                self.0.get(why as usize).copied().unwrap_or(0)
            }

            /// Each reason and its count.
            pub fn iter(&self) -> impl Iterator<Item = ($Reason, u32)> + '_ {
                $Reason::ALL.iter().copied().zip(self.0.iter().copied())
            }
        }

        impl Default for $Counters {
            fn default() -> Self {
                Self::new()
            }
        }
    };
}
pub(crate) use reasons;

reasons! {
    /// Why a frame from the wire is dropped. The checks run in this order,
    /// and the first that fails gives the reason.
    pub enum Dropped;
    /// How many frames were dropped, for each reason. A count stops at its
    /// highest value.
    pub struct Counters;

    // ---- Ethernet ----
    /// Shorter than an Ethernet header.
    FrameShort => "frame-short",
    /// Longer than the link's longest frame.
    FrameLong => "frame-long",
    /// For another card, or for a group that we haven't joined.
    EtherDestination => "ether-destination",
    /// The sender's Ethernet address is a group's, or all zeros.
    EtherSource => "ether-source",
    /// Not IPv6. A frame with a VLAN tag is this too.
    EtherType => "ether-type",
    // ---- The IPv6 header ----
    /// Shorter than an IPv6 header.
    Ipv6Short => "ipv6-short",
    /// Another version.
    Version => "version",
    /// The header says that more follows than the frame has.
    PayloadLength => "payload-length",
    /// From a multicast group.
    SourceGroup => "source-group",
    /// From `::1`.
    SourceLoopback => "source-loopback",
    /// From an IPv4 address in IPv6's form.
    SourceMapped => "source-mapped",
    /// To `::1`.
    DestinationLoopback => "destination-loopback",
    /// To an address that isn't ours, or isn't ours yet.
    Destination => "destination",
    // ---- Extension headers ----
    /// More than [`EXTENSIONS_MAX`](crate::EXTENSIONS_MAX)
    /// extension headers.
    ExtensionCount => "extension-count",
    /// Extension headers of more than
    /// [`EXTENSION_OCTETS_MAX`](crate::EXTENSION_OCTETS_MAX)
    /// octets together.
    ExtensionOctets => "extension-octets",
    /// An extension header that the packet ends in.
    ExtensionCut => "extension-cut",
    /// Hop-by-hop options after another header.
    HopByHopPlace => "hop-by-hop-place",
    /// An option that its header ends in, or a router alert that isn't 2
    /// octets.
    OptionLength => "option-length",
    /// An unknown option that says to drop the packet.
    OptionUnknown => "option-unknown",
    /// A fragment.
    Fragment => "fragment",
    /// A routing header.
    Routing => "routing",
    /// Any other header, or none.
    NextHeader => "next-header",
    // ---- Checksums ----
    /// An ICMPv6 message shorter than its header.
    IcmpShort => "icmp-short",
    /// Its checksum is wrong.
    IcmpChecksum => "icmp-checksum",
    /// A UDP header that is cut, or a length in it that is under 8 or more
    /// than the packet has.
    UdpLength => "udp-length",
    /// A UDP packet with no checksum.
    UdpNoChecksum => "udp-no-checksum",
    /// Its checksum is wrong.
    UdpChecksum => "udp-checksum",
    /// A TCP segment shorter than its header.
    TcpLength => "tcp-length" if feature = "time-flows",
    /// Its checksum is wrong.
    TcpChecksum => "tcp-checksum" if feature = "time-flows",
    // ---- The source, now that the message is known ----
    /// From an address of our own, assigned or tentative, and not a
    /// neighbor advertisement.
    OwnSource => "own-source",
    /// From `::`, and not a message that may be.
    SourceUnspecified => "source-unspecified",
    // ---- UDP ----
    /// A datagram to a multicast group.
    UdpGroup => "udp-group",
    // ---- TCP ----
    /// A segment to a multicast group.
    TcpGroup => "tcp-group" if feature = "time-flows",
    // ---- ICMPv6 ----
    /// An ICMPv6 error, which we ignore. Packet Too Big is one.
    IcmpError => "icmp-error",
    /// A redirect, which we ignore.
    Redirect => "redirect",
    /// A router solicitation, which is for routers.
    RouterSolicitation => "router-solicitation",
    /// Any other ICMPv6 message that isn't for us.
    IcmpType => "icmp-type",
    /// An echo request or a message of neighbor discovery whose code isn't
    /// 0.
    IcmpCode => "icmp-code",
    /// An echo request with no identifier and sequence number.
    EchoLength => "echo-length",
    // ---- Neighbor discovery ----
    /// It has crossed a router: its hop limit isn't 255.
    NdHopLimit => "nd-hop-limit",
    /// Shorter than its fixed part.
    NdLength => "nd-length",
    /// An announcement from an address that isn't link-local.
    NdSource => "nd-source",
    /// About a multicast group.
    NdTarget => "nd-target",
    /// A probe for an address in use, sent to anything but the address's
    /// solicited-node group.
    ProbeDestination => "probe-destination",
    /// A probe that names a hardware address.
    ProbeLinkAddress => "probe-link-address",
    /// An advertisement to a group that says it was asked for.
    Solicited => "solicited",
    /// An option of length 0.
    NdOptionZero => "nd-option-zero",
    /// An option that the message ends in.
    NdOptionCut => "nd-option-cut",
    /// More than [`OPTIONS_MAX`](crate::nd::OPTIONS_MAX) options.
    NdOptionCount => "nd-option-count",
    /// A hardware address that no card has.
    NdLinkAddress => "nd-link-address",
    // ---- Multicast listener queries ----
    /// A query whose hop limit isn't 1.
    QueryHopLimit => "query-hop-limit",
    /// A query from an address that isn't link-local.
    QuerySource => "query-source",
    /// A query without the router alert for multicast listeners.
    QueryAlert => "query-alert",
    /// A query of no version's length, or shorter than its sources.
    QueryLength => "query-length",
    /// A query for an address that is no group.
    QueryGroup => "query-group",
}
