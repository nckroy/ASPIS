<!-- SPDX-FileCopyrightText: 2026 Nicole Roy -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# Reaching the realm from behind a router

*2026-12-24. How a node that nobody can reach from outside, or that moves from network to network, takes part in its realm: a tunnel to a hub. It led to [0102](../decisions/0102-a-tunnel-to-the-realm.md), proposed. Nothing here is built. The other half of the work, IPv4, is in [its own note](ipv4.md).*

The project owner's words, of 2026-12-24: "internode connections should be able to happen via a wireguard vpn to the rest of the realm. This is important for realms behind NAT/firewalls and for mobile nodes like laptops." And in the same hour: "ASPIS will need to also support IPv4."

**Terms.** NAT is network address translation: a router gives many machines one public address, and lets a packet in only if it answers one that went out. Carrier-grade NAT does this once more at the provider, for many customers together. A VPN is a virtual private network. WireGuard® is a VPN protocol and the software for it. (["WireGuard" and the "WireGuard" logo are registered trademarks of Jason A. Donenfeld](https://www.wireguard.com/).) A **tunnel** here is one WireGuard session between two machines. The **outer** packet is what the network sees, and the **inner** packet is what the tunnel carries. A **hub** is a machine that every node can reach, and that passes inner packets on. MTU is the maximum transmission unit, the largest packet that a link carries. PSK is a pre-shared key.

1. [The cases](#1-the-cases)
2. [What QUIC does alone, and where it stops](#2-what-quic-does-alone-and-where-it-stops)
3. [The shape](#3-the-shape)
4. [Layers and trust](#4-layers-and-trust)
5. [The hub](#5-the-hub)
6. [Which way a call goes](#6-which-way-a-call-goes)
7. [Inner addresses](#7-inner-addresses)
8. [Keys, from enrollment to a lost laptop](#8-keys-from-enrollment-to-a-lost-laptop)
9. [Joining from outside](#9-joining-from-outside)
10. [Moving and sleeping](#10-moving-and-sleeping)
11. [Sizes](#11-sizes)
12. [Networks that the tunnel doesn't get through](#12-networks-that-the-tunnel-doesnt-get-through)
13. [Denial of service](#13-denial-of-service)
14. [Where it sits on a node](#14-where-it-sits-on-a-node)
15. [Tests](#15-tests)
16. [What was considered and not chosen](#16-what-was-considered-and-not-chosen)
17. [What must be decided when](#17-what-must-be-decided-when)
18. [Open questions](#18-open-questions)

## 1. The cases

| Case | What is in the way | What helps |
|---|---|---|
| **Nodes on one link** | Nothing | They talk directly, as [0089](../decisions/0089-node-networking.md) has it. No tunnel |
| **A laptop in a hotel, a realm at home** | The home router lets nobody in. The hotel's address is the hotel's, and changes tomorrow | The laptop keeps a tunnel to a hub. The hub is a node at home, if its router passes one UDP port on to it, or a machine outside |
| **A realm at home behind one router** | The nodes reach each other, but nothing outside reaches them | As above. While everybody is at home the tunnel carries nothing but its own upkeep |
| **Two sites, each behind a router** | Neither lets the other in | The nodes of each site talk directly. Between the sites calls go through the hub, which may stand at one of the two |
| **A node behind carrier-grade NAT** | The customer can't open a port, since the outer router isn't theirs | The node dials out. The hub must stand somewhere else |
| **A firewall that lets only answers in,** also with public IPv6 addresses | An address that is known and still doesn't answer | The same. IPv6 alone doesn't make a node reachable |
| **Every node hidden, no port to open anywhere** | Nobody can be the hub | A machine outside. Until ASPIS runs in a cloud (C81), that is a machine with another system |

## 2. What QUIC does alone, and where it stops

Calls between nodes go over QUIC ([0093](../decisions/0093-the-secure-rpc-transport.md), proposed), and QUIC was made for clients that move. That takes ASPIS some of the way:

- **A hidden node can call a reachable one,** and since a connection carries calls both ways, it can then be called too. This needs no tunnel.
- **But only while the connection stands.** It ends after 30 seconds without traffic, and is kept alive only while something is held of the peer (0093, rule 9). After that the router forgets the way back, and nobody can call the node.
- **Only the end that dialed can move.** RFC 9000, section 9 lets only the client change its address. The code does the same: a client drops every datagram that comes from another address than the one it dialed. Which of two nodes dialed is chance. So a laptop that *was* dialed loses the connection when it changes networks, and with it the sessions that its peer holds.
- **Two hidden nodes can't meet** without a third.

So something has to keep one way open all the time, and give each node an address that stays. That is what the tunnel does. It adds no secrecy that a call needs, and no identity.

## 3. The shape

Each node keeps one tunnel open to a hub. Its router lets the answers in, because the node spoke first. The hub passes packets from one tunnel to another. Inside, each node has an address of its own that never changes, whatever network it is on.

```mermaid
flowchart LR
    subgraph home["Home, behind one router"]
        A["Founding node"]
        B["Second node"]
    end
    subgraph away["A hotel"]
        L["Laptop"]
    end
    subgraph site["Another site,<br>carrier-grade NAT"]
        C["Third node"]
    end
    H["Hub<br>one UDP port that<br>others can reach"]
    A <-->|"direct"| B
    A <-->|"tunnel"| H
    B <-->|"tunnel"| H
    H <-->|"tunnel"| L
    H <-->|"tunnel"| C
```

**What goes through the tunnel:** calls between nodes of the realm, and nothing else. That is UDP to and from port 51515, over IPv6 inside the tunnel. A new node's first call and its first question for the time use the same port, so they go through too.

**What doesn't:** the questions to public time servers and name servers, what people's programs send to the internet, and the realm's HTTPS. The tunnel is not a way to the internet through somebody else's line, and a hub that is a node of ours never passes a packet out of the realm.

## 4. Layers and trust

| Layer | What it does | What rests on it |
|---|---|---|
| The outer packet, IPv4 or IPv6 | Gets from the node to the hub | Nothing |
| WireGuard | Keeps the way open, and follows a node that moves | That packets arrive, and who sees which nodes talk |
| The inner packet, IPv6 and UDP | Names the two nodes by their inner addresses | Nothing. An address is a hint |
| QUIC with TLS 1.3 | X25519 with ML-KEM-768, ChaCha20-Poly1305, and composite certificates at both ends, which the authorization tree is asked about | Secrecy, and who the other node is |
| The call | Its token, its proof and the policy | What it may do |

**One rule carries all of this: the tunnel is a way for packets, and never a reason to trust one.** No manager, no policy and no log says of a caller that it "came through the tunnel". A node at the other end of a tunnel is a stranger until its certificate was checked.

The rule is needed because WireGuard's handshake is weaker than ASPIS asks for. Its only key exchange is X25519 ([the protocol](https://www.wireguard.com/protocol/)), and its makers say that it is "not, by default, post-quantum secure" ([known limitations](https://www.wireguard.com/known-limitations/)). ASPIS counts on ML-KEM-768 to hold when X25519 doesn't ([0003](../decisions/0003-hybrid-post-quantum-cryptography.md), Consequences). So:

| Who | Can | Can't |
|---|---|---|
| Somebody on the way, with nothing broken | See that a node talks to the hub, when and how much; know the protocol by its first octets; block it | See which node it talks to behind the hub |
| Somebody who recorded the tunnel, and breaks X25519 years later | Read the inner packets' headers: which nodes talked, when, how much | Read a call. The inner packets are QUIC, whose key also needs ML-KEM-768 |
| Somebody who breaks X25519 today, and knows the public keys | All of that at once. Pose in the tunnel as a node or as the hub, and send packets into the inner network. Move or stop a node's tunnel. Shut one pair of keys out for good, with one forged message ([section 8](#8-keys-from-enrollment-to-a-lost-laptop)) | Read a call, make one, or pass for a node: that takes the node's composite key |
| Somebody with a node's tunnel key | The same for that one node, from then on | Open tunnels that were recorded before. WireGuard's sessions have forward secrecy |
| Whoever runs the hub | See for all nodes who talks to whom, when and how much. Drop, delay and misroute packets, and use any inner address | Read a call, make one, or pass for a node |

Compared with no tunnel, nobody learns more than a network sees today, but for the hub, which sees it for the whole realm in one place. **What an attacker in the tunnel does gain is a way to disturb:** they can take up the few places that the network server keeps for handshakes ([0093](../decisions/0093-the-secure-rpc-transport.md), rule 8). Its limits hold inside the tunnel as they do outside.

**The PSK.** WireGuard has room for a secret that both ends know beforehand. It is mixed into the second message of the handshake. If it is secret and strong, a recorded tunnel stays closed even when X25519 is broken. It doesn't cover the first message, so it neither hides who called nor stops the forged message above.

For ASPIS the gain is small, because the calls are safe without it. It would hide the inner headers. The danger is larger: when the two ends disagree about it, the node is cut off. **So the first version leaves it empty.** The second step is known, and it is the one that WireGuard's author names ([his message of 2026-12-02](https://lists.zx2c4.com/pipermail/wireguard/2026-December/009817.html)): the node and a hub that is an ASPIS node take the PSK from their QUIC connection, which is hybrid and shows both certificates. The old one stays until the new one has carried a handshake.

**Another version is coming.** In the same message the author says that he has begun to look into a "WireGuard v2". It has no design and no date yet. WireGuard negotiates nothing, so version 2 will be another protocol to us. The kind and the version of a tunnel are stored beside each key, and nothing above the tunnel server knows which it is.

## 5. The hub

Every hub needs one UDP port that the nodes can reach, over IPv4 or IPv6. It may be one of two things.

| | A node of the realm | An ordinary machine with WireGuard |
|---|---|---|
| Where | At home, with one port passed on by the router, or in a data center | A rented machine, or a router that can do it |
| What it learns | It is in the realm already | Which nodes talk, when and how much. Never what |
| Who keeps its list of nodes | It does, from the registry | A person, by hand. The realm writes the lines for its configuration |
| A node that was removed | Loses the tunnel when the tree says so, as fast as its calls end | Keeps the tunnel until a person takes it off the list. It can make no call |
| What it takes | A share of the processor and of the line for all that it passes on | A machine that isn't ASPIS, with an owner |

Because the protocol is WireGuard's, unchanged, a node doesn't know which of the two it has. **The recommendation is to allow both,** and it is the project owner's choice (question 1 of [0102](../decisions/0102-a-tunnel-to-the-realm.md)).

- **A hub that is a node passes on little.** The inner source must be the address of the node whose tunnel it came through. The destination must be another node on the list. Only IPv6 with UDP on port 51515 goes on. Everything else is dropped and counted, and nothing is answered.
- **An ordinary hub does the first of these by itself,** if its list gives each node its one address. WireGuard then drops a packet whose inner source isn't the sender's. A person should also let nothing but UDP port 51515 through between nodes. The hub itself can still use any address.

**Up to two hubs.** Each has a small network of its own, and each node an address in both. A node keeps both tunnels open. If a call through one gets no answer, the next address is tried, and that is the one through the other. So two hubs need to know nothing of each other, and ordinary ones will do.

**Without a hub** ASPIS works as before. Nodes that have addresses for each other talk, and the others are `unreachable`, as [0004](../decisions/0004-network-transparency-and-failure.md), rule 3 has it. The same holds when the only hub fails: direct connections go on, and those through the hub end after 30 seconds. Nothing waits for a hub at boot.

**How a node finds the hub.** By settings: its public key and one or more addresses with ports. An enrolled node also learns them from the registry. An address that changes, as at many homes, is an open question ([section 18](#18-open-questions)).

## 6. Which way a call goes

The locator turns a node into addresses to try (0089, rule 5). The tunnel is one more source for it. **Direct first, then the tunnel,** is the recommendation, and the project owner's choice (question 2 of 0102). In order:

1. the address where the node last proved itself;
2. an address on a link that this node is on too;
3. a public address, IPv6 before IPv4;
4. the inner address, or the two of them;
5. a private address that isn't on a link of ours. In a hotel, `192.168.1.10` is somebody else's machine.

Today a dead address costs 6 seconds before the next one is tried. That was rare with one kind of address, and is common with several. So the next address is tried after about a second of silence, while the first may still answer. The number is measured in C89.

A connection stays on the way that it began on. A laptop that comes home goes on through the hub until its connection ends, and takes the direct way with the next one.

**The other choice is always to use the tunnel** once a node has one. It is simpler. It also hides from the local network which addresses a node tries, and no connection ever breaks because a node moved. But two nodes on one table would talk through the hub, and stop when it does.

## 7. Inner addresses

Nobody hands them out. Everybody can work them out:

- **the first 48 bits** are a private IPv6 prefix (RFC 4193): `fd`, then 40 bits of SHA3-256 over a label and the realm's name, which never changes;
- **the next 16** are the hub's number, 1 or 2;
- **the last 64** are bits of SHA3-256 over another label and the node's UUID.

So the authority in an object ID leads straight to an address, which is what [0004](../decisions/0004-network-transparency-and-failure.md), rule 5 calls the first hint. A node that gets a new identity gets a new address with it. The registry refuses a second node with the same one, which chance won't bring about.

**An inner address proves nothing.** It isn't a node's name, it goes into no certificate and into no policy. It can be worked out from a public name, so it is no secret either.

Private IPv4 addresses inside would clash with those of the networks that nodes visit. That is one reason why the inside is IPv6 alone, also when the outside is IPv4.

## 8. Keys, from enrollment to a lost laptop

| When | What happens |
|---|---|
| **First start** | The tunnel server makes an X25519 key pair, after the entropy gate and under the conditions for long-lived keys ([0021](../decisions/0021-entropy-before-keys.md), rule 5). It is a key of its own: no other key is used for it, made from it or vouched for by it. It lies in an object on the node's encrypted volume. No image holds one |
| **Enrollment** | The node sends the public half to the CA with its request ([0095](../decisions/0095-admission-enrollment-and-the-rpc-ca.md), rule 2). The registry keeps it beside the node's addresses, and only the realm's nodes may read either. It isn't in the authorization tree |
| **Each session** | WireGuard makes new session keys every two minutes. The old ones are cleared |
| **After a restore of the machine** | All sessions are dropped before anything is sent, since two copies would use one key with the same numbers. Linux does the same for a copied virtual machine |
| **A new identity** ([0087](../decisions/0087-restores-copies-and-a-nodes-new-authority.md)) | A new tunnel key with it |
| **A change by hand, or after a lockout** | The node makes a new pair and tells the registry, over any way that works. The hub takes both until the new one has carried a handshake |
| **A lost laptop** | Somebody removes the node. Its certificate is refused from then on, and its connections close (0020, rule 7). A hub that is a node drops the tunnel by the same answer of the tree. At an ordinary hub a person deletes the entry |

A thief of a laptop that is off gets no key: the disk is sealed under a passphrase ([0097](../decisions/0097-a-nodes-keys-and-disk-are-sealed-under-a-passphrase.md), proposed). With a running laptop they have what the node has, until somebody removes it.

There is no change of keys by the calendar. An old tunnel key opens no old session, and what it opens later is only the way in to the inner network.

**The count in the handshake.** Each first message carries a number of 96 bits that must be greater than the last. WireGuard fills it with the time. Its paper says that it "simply must be a per-peer monotonically increasing 96-bit number". An ASPIS node may have no date, and may need the tunnel to ask for one. It would also shut itself out if a date was ever too far ahead. **So a node uses a count and never the date:** how often the machine has started, which the genesis slot already keeps ([0086](../decisions/0086-key-records-and-the-key-service.md), rule 2), and then the seconds since the start.

If an old copy of a disk is put back, the count is behind. The hub is then silent, as it is to everybody whom it doesn't accept. So after 90 seconds of silence, one whole attempt, the count jumps ahead as if the machine had started again, and the jump is stored. Each attempt closes the gap by one start.

**One forged message can shut a pair out.** Whoever has one of the two private keys, or breaks X25519, can send the greatest number there is. A PSK doesn't prevent it. Only a new key for the node helps, and that is why the registry can replace one.

## 9. Joining from outside

A new node makes its first call by itself (0095, rule 6). If the founding node has an address that it can reach, it needs no tunnel, however hidden the new node is.

If the founding node is hidden too, the hub must know the new node before the realm does. So an administrator makes an **invitation:** the hub's public key and addresses, a one-time tunnel key, and the inner address of the CA's node. It goes to the new node together with what a person hands over anyway: the realm's name, its fingerprint and the tree's key number (0095, rule 1).

```mermaid
sequenceDiagram
    autonumber
    actor A as Administrator
    participant N as New node
    participant H as Hub
    participant F as Founding node:<br/>registry and CA
    N-->>A: shows its UUID
    A->>F: approve this UUID, make an invitation
    F->>H: one-time public key, for this address alone
    F-->>A: invitation: hub, one-time key
    A->>N: realm's name, fingerprint,<br/>key number, invitation
    N->>H: tunnel with the one-time key
    N->>F: first call through the hub:<br/>only the server shows certificates
    Note over N,F: The node checks the realm's fingerprint.<br/>The CA checks the genesis key<br/>and the approval.
    N->>F: request, with its own tunnel key
    F-->>N: certificate
    F->>H: the node's own tunnel key
    N->>H: tunnel with its own key
    Note over H: The one-time key ends.
    N->>F: calls, with certificates at both ends
```

- **An invitation admits nobody.** It opens a way to one port of one node, where its holder is a stranger like any other. What lets a node in is still the approval of its fingerprint.
- **It ends** when the node has joined, and after 7 days at the latest, as the approval does.
- **It is a secret of small worth,** for one node, and is never in an image ([0021](../decisions/0021-entropy-before-keys.md), rule 11). How it gets to the node is C76's: a key of 32 octets is too long to type with pleasure.
- **Both keys belong to one inner address,** and a hub gives an address to one key at a time. So the one-time key ends when the node's own has carried a handshake, and not before the certificate is through.
- **At an ordinary hub** a person enters the one-time key, and exchanges it for the node's own when the node has joined.

## 10. Moving and sleeping

- **A node that moves.** The IP server says that the addresses changed. The tunnel server sends one packet at once, and the hub takes the outer address of the last packet that was authentic. No handshake is needed. The inner addresses stay, so QUIC notices nothing but a pause, and calls and sessions go on if it is shorter than 30 seconds. A new IPv6 address takes 1 to 2 seconds, and a new IPv4 address 4 to 7 ([IPv4 note](ipv4.md#4-getting-an-address)).
- **QUIC doesn't know that the way is another one.** It goes on with its old measure of the path's speed and size, and corrects both by loss.
- **A connection that was direct isn't carried over.** The laptop leaves home, the connection dies after 30 seconds, and the next call goes through the tunnel. Sessions of the old connection are gone. Whether a node should dial anew by itself when its addresses change is a question for the transport, also without a tunnel.
- **Keeping the way open.** A node sends an empty packet of 32 octets when it has sent nothing for 25 seconds. That is the value that WireGuard's manual suggests. RFC 4787 forbids routers to forget a UDP mapping in under two minutes, and some forget sooner. The tunnel stands before QUIC dials, so no call waits for its handshake.
- **What that costs a battery** nobody has measured.
- **Sleep.** ASPIS can't suspend a machine yet. When it can, a sleeping node sends nothing and is `unreachable`, which is true. After waking, the tunnel server starts with a new handshake, because the node's count stands still in sleep ([0088](../decisions/0088-time-on-a-node-and-between-nodes.md), rule 2) and its sessions may be old.

## 11. Sizes

| | Octets |
|---|---|
| QUIC's smallest first datagram | 1,200 |
| The inner packet: 40 for IPv6 and 8 for UDP | 1,248 |
| WireGuard: 16 of header, 16 of tag, filled up to a multiple of 16 | 1,280 |
| The outer packet over IPv4: 8 for UDP and 20 | **1,308** |
| The outer packet over IPv6: 8 for UDP and 40 | **1,328** |

- **A path that carries less than 1,308 or 1,328 octets can't be used.** IPv6 promises only 1,280. ASPIS never fragments (0089, rule 7), and doesn't begin to for the tunnel. The node knows its own link's size and says so at once. A smaller link farther on shows itself by handshakes of the tunnel that work while nothing of QUIC's arrives. That is logged by name, too.
- **On Ethernet** the inner packet may have 1,420 octets, so QUIC gets up to 1,372. Without the tunnel it is 1,452. QUIC finds the size by probing.
- **An ordinary hub** may send outer IPv4 packets that routers are allowed to fragment, as Linux does. ASPIS drops fragments, so this is a path that is too small.

## 12. Networks that the tunnel doesn't get through

- **Only TCP port 443,** as in some offices and hotels. Neither QUIC nor WireGuard goes over TCP, and WireGuard's makers say that it won't. RFC 9308 cites measurements by which 3% to 5% of networks block all UDP. Nothing here helps, and the node says so. What could help later is a relay that takes datagrams over HTTP (RFC 9298), a protocol and a server of its own ([D176](design-backlog.md#m9-federation-and-extension)). A hub that listens on UDP port 443 helps where a firewall looks only at the port.
- **A captive portal,** the web page that wants a click or a room number first. ASPIS has no web browser. The node sees an address that works and a hub that doesn't answer. A phone's hotspot is the way round.
- **A network that blocks WireGuard.** It is easy to recognize, and hiding isn't its aim.
- **IPv6 alone, with a translator to IPv4 (NAT64).** This works. The node builds an IPv6 address for a hub that has only an IPv4 address, with the prefix that the router announces ([IPv4 note, section 6](ipv4.md#6-networks-with-nat64)).

## 13. Denial of service

- **Strangers.** A hub's port is open to the internet. A first message carries a code that is keyed with the hub's public key. If it is wrong, the message is dropped after one hash, and nothing is kept or sent. So a scan finds nothing there.
- **Somebody who knows the public key,** such as a node that was removed, can make the hub do key exchanges. Under load it answers with a cookie instead, a small reply that only the real sender's address gets. Only then do limits for each address count. No answer of WireGuard's is larger than what caused it, so a hub can't be used to flood others.
- **The tunnel server has a share of the processor of its own,** and nothing else on the node waits for it but calls through the tunnel. The IP server is shared. A flood at a hub's port slows down that node's whole network, as any flood does.
- **An ASPIS hub is slow today.** The IP server brought 29 to 46 datagrams a second there and back, in QEMU on a laptop (0089, Consequences). A hub handles each datagram twice. What it can do on hardware nobody knows, so C91 measures before anybody is told to use one for a realm of any size.
- **On a node with one processor core there is probably no room.** The servers of M4 may not fit there even without this one (0089, Consequences).

**Rules for the code, each from a fault that somebody had:**

- The hub's idea of where a node is moves only after a packet was authentic and wasn't seen before. Zephyr moved it on an unchecked one (CVE-2026-79977).
- An old first message that is sent again after a restart moves nothing.
- When both ends begin at once, one of them wins by a fixed rule, and a timer always runs.
- Filling is cut off by the inner packet's own length.

## 14. Where it sits on a node

A program of its own, the **tunnel server,** stands between the IP server and the network server.

- **Below** it is a client of `aspis.net.udp/1` with a flow of its own. **Above** it serves the same interface to the network server. So the engine, QUIC and the calls don't change. The network server's thread for the network has two sessions instead of one, and picks by the address.
- **Not in the IP server,** which parses what strangers send and holds no session keys, on purpose (0089, rule 1). **Not in the network server,** for the same reason the other way round.
- **It makes the inner headers itself.** They are plain IPv6 and UDP, so any hub can pass them on. It needs no neighbor discovery and no routes.
- **No network can draw inner packets out of the tunnel.** Known attacks do that to VPNs, with a route or a wide subnet that the local network hands out ([TunnelVision](https://nvd.nist.gov/vuln/detail/CVE-2024-3661), [TunnelCrack](https://tunnelcrack.mathyvanhoef.com/)). Here the IP server never sees an inner address. It sees one flow to the hub.
- **It needs one change first:** `crates/net` doesn't compile with a second flow that isn't for strangers, until each session has its own share of the places for waiting datagrams (0089, rule 13).
- **It is written by us,** with no heap and no unsafe code, over `aspis-crypto`. The crates that supply X25519 and ChaCha20-Poly1305 today also have what is missing, BLAKE2s and XChaCha20-Poly1305.

The neutral name is on purpose. The [trademark policy](https://www.wireguard.com/trademark-policy/) keeps the name WireGuard for the project's own software. It offers permission by email. Whether naming the protocol in our documents needs one is a legal question that this note can't answer, so the project owner writes that email before the first public release.

## 15. Tests

1. **On the host:** the handshake against vectors that a second implementation made, since the project publishes none that we found. Two ends and a hub as a seeded model, on a network that loses, delays, repeats and reorders, with crossed handshakes, a hub that starts again, a node that moves, a count that is behind, a restore, and at least one change of session keys.
2. **Fuzz targets:** each kind of message, and a whole tunnel driven by a script, with another library as the oracle in the fuzz workspace.
3. **In QEMU:** two nodes and a hub in the test's runner, which can lie, drop and copy. Between them a translator that forgets after 30 seconds. Either node moves, also the one that was dialed.
4. **Against software that others wrote:** `wireguard-go` in a container, by hand and at night, for longer than three minutes. Linux's own by hand before C91 is done.
5. **For the rule of section 4:** a hub that has every tunnel key must not get one call through, and not one that it can read.

## 16. What was considered and not chosen

| Option | Why not |
|---|---|
| **Nothing in ASPIS:** a public address or a port for each node | Not in anybody's hands in a hotel or behind carrier-grade NAT |
| **QUIC alone, kept alive to a reachable node,** which passes calls on | The node in between would hold the calls in the clear, or needs a new protocol to pass QUIC on unread. And the owner asked for WireGuard |
| **Every node with every other,** with a place where they meet | Both must send at the same moment, and two strict translators can't be crossed at all. Makers of such software count about nine pairs of ten that succeed. It then needs a relay for the rest, which is the hub. It may come later as a shorter way ([D176](design-backlog.md#m9-federation-and-extension)) |
| **A port asked of the router** (PCP, RFC 6887) | Often switched off, and it reaches only the nearest router. It may later spare a person one setting at a hub at home |
| **Tailscale, Headscale, NetBird, Nebula, innernet** | Each brings a service that knows nodes, keys and rules. The realm has a registry, a CA and a tree for that. From innernet comes the idea of an invitation with a one-time key |
| **Rosenpass for the PSK** | A second protocol with other algorithms than ours, and its own handshake. Our QUIC connection gives the same secret |
| **A changed WireGuard with post-quantum keys** | It exists in papers. No ordinary hub speaks it |
| **Trust in the tunnel instead of QUIC inside it** | X25519 alone, one secret for each machine, no revocation by the tree |
| **A library** | `gotatun` was audited, and needs `std` and C code. `sanstun` is close to our style, needs a heap and wasn't audited. `wireguard-sans-io` has the right form, one author and no known users. The protocol is small, about 2,800 lines in `sanstun`. The risk is in its timers, not in the cryptography, and those have to be tested by us in any case. `sanstun` is the second choice, and an oracle for the tests |
| **IPsec** | Larger by far, and ordinary home machines have no easy hub for it |

## 17. What must be decided when

**In what order it is built.** First [IPv4](ipv4.md) (C89), since most networks that hide a node are IPv4. Then the node's end of the tunnel (C90), which works with any ordinary hub. Then an ASPIS node as the hub, and the invitation (C91). A login on one node waits for none of this, and neither do two nodes on one link (C40).

**Before C36 publishes its interfaces:**

- an address may be IPv4 or IPv6, and a node may name up to 8;
- a request to the CA has a place for a tunnel key, which is a kind and 32 octets, and the new key's signature covers it;
- the registry keeps that key beside the addresses, can replace it, and gives both to nodes of the realm alone.

**Before C76 decides how settings reach a new node:** that they may include a hub and a one-time key, which is a secret.

**Before C40 builds its harness:** that two nodes may stand on different networks, with a translator between them, and that either family may be missing.

**At all times:** no address is a node's identity, and nothing assumes that every node can be reached.

## 18. Open questions

- **A hub whose address changes.** A name in DNS would do. An answer from DNS would only be a hint, since the hub's key decides. No server but the client for time servers asks DNS today. C91 decides.
- **How a hub that is a node learns its own public address,** which only others see. At first a person says it.
- **Which program hands the tunnel server its list,** and how the node asks the registry for changes. C90 decides.
- **How far apart the tries of several addresses are,** and whether a node dials anew when its own addresses change (C89, with C29's numbers).
- **Whether other programs than the network server may use the tunnel.** Not in the first version. The owner's words are about connections between nodes.
- **A direct way between two hidden nodes, and networks with TCP alone:** [D176](design-backlog.md#m9-federation-and-extension).
- **Realms that call each other.** Two realms have two hubs and two prefixes. Whether a hub passes packets between them is C62's.
