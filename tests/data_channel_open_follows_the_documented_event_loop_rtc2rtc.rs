//! Peers driven by the documented event loop open their data channels without waiting for a
//! timer.
//!
//! That loop drains `poll_write` first, then `poll_event` and `poll_read`, and then sleeps until
//! `poll_timeout`. Handlers react to events while `poll_event` runs, and some of those reactions
//! are packets: the SCTP client queues its INIT once the DTLS handshake completes, and a
//! negotiated channel queues its open once the association is up. Those packets were left for
//! the next pass, and nothing reported a deadline for it, so the loop slept with them queued
//! until some timer woke it, often an ICE keepalive a second or more away. The DTLS client's
//! first flight waited the same way, in its endpoint, for the first retransmission.
//!
//! The peers exchange datagrams in memory, on a virtual clock. Each turn, a peer reads
//! everything that reached it, then runs one pass of the documented loop.

use anyhow::Result;
use rtc::data_channel::RTCDataChannelInit;
use rtc::peer_connection::configuration::RTCConfigurationBuilder;
use rtc::peer_connection::configuration::setting_engine::SettingEngineBuilder;
use rtc::peer_connection::event::{RTCDataChannelEvent, RTCPeerConnectionEvent};
use rtc::peer_connection::state::RTCIceConnectionState;
use rtc::peer_connection::transport::{
    CandidateConfig, CandidateHostConfig, RTCDtlsRole, RTCIceCandidate,
};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::sansio::Protocol;
use rtc::shared::{TaggedBytesMut, TransportContext, TransportProtocol};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

const DEADLINE: Duration = Duration::from_secs(30);
const MAX_TURNS: usize = 10_000;

struct Peer {
    name: &'static str,
    pc: RTCPeerConnection,
    addr: SocketAddr,
    inbox: Vec<TaggedBytesMut>,
    ice_connected: Option<Instant>,
    opened: bool,
}

impl Peer {
    fn new(
        name: &'static str,
        addr: SocketAddr,
        answering_dtls_role: RTCDtlsRole,
        now: Instant,
    ) -> Result<Self> {
        let mut pc = RTCPeerConnectionBuilder::new()
            .with_configuration(RTCConfigurationBuilder::new().build())
            .with_setting_engine(
                SettingEngineBuilder::new()
                    .with_answering_dtls_role(answering_dtls_role)
                    .build(),
            )
            .build(now)?;
        let host = CandidateHostConfig {
            base_config: CandidateConfig {
                network: "udp".to_owned(),
                address: addr.ip().to_string(),
                port: addr.port(),
                component: 1,
                ..Default::default()
            },
            ..Default::default()
        }
        .new_candidate_host()?;
        pc.add_local_candidate(RTCIceCandidate::from(&host).to_json()?)?;
        Ok(Self {
            name,
            pc,
            addr,
            inbox: Vec::new(),
            ice_connected: None,
            opened: false,
        })
    }

    /// Reads what reached the peer, then runs one pass of the documented loop up to the point
    /// where it would sleep, and returns what it sent.
    fn turn(&mut self, now: Instant) -> Result<Vec<TaggedBytesMut>> {
        for datagram in self.inbox.drain(..) {
            self.pc.handle_read(datagram)?;
        }
        let mut written = Vec::new();
        while let Some(datagram) = self.pc.poll_write() {
            written.push(datagram);
        }
        while let Some(event) = self.pc.poll_event() {
            match event {
                RTCPeerConnectionEvent::OnIceConnectionStateChangeEvent(
                    RTCIceConnectionState::Connected,
                ) => self.ice_connected = Some(now),
                RTCPeerConnectionEvent::OnDataChannel(RTCDataChannelEvent::OnOpen(_)) => {
                    self.opened = true;
                }
                _ => {}
            }
        }
        while self.pc.poll_read().is_some() {}
        Ok(written)
    }

    /// The loop now sleeps until `poll_timeout`, unless that has already passed. It must not
    /// sleep with packets still queued, as nothing sends them before it wakes.
    fn assert_nothing_stranded(&mut self, now: Instant) {
        let due = self.pc.poll_timeout().is_some_and(|timeout| timeout <= now);
        if !due {
            assert!(
                self.pc.poll_write().is_none(),
                "{}: the loop would sleep with a packet queued",
                self.name
            );
        }
    }

    fn deliver(&mut self, from: SocketAddr, datagrams: Vec<TaggedBytesMut>, now: Instant) {
        for datagram in datagrams {
            self.inbox.push(TaggedBytesMut {
                now,
                transport: TransportContext {
                    local_addr: self.addr,
                    peer_addr: from,
                    ecn: None,
                    transport_protocol: TransportProtocol::UDP,
                },
                message: datagram.message,
            });
        }
    }
}

struct Pair {
    start: Instant,
    now: Instant,
    offerer: Peer,
    answerer: Peer,
}

impl Pair {
    fn new(negotiated: bool, port: u16) -> Result<Self> {
        let now = Instant::now();
        let mut offerer = Peer::new(
            "offerer",
            SocketAddr::from(([127, 0, 0, 1], port)),
            RTCDtlsRole::Server,
            now,
        )?;
        let mut answerer = Peer::new(
            "answerer",
            SocketAddr::from(([127, 0, 0, 1], port + 1)),
            RTCDtlsRole::Client,
            now,
        )?;
        let init = RTCDataChannelInit {
            negotiated: negotiated.then_some(0),
            ..Default::default()
        };
        offerer.pc.create_data_channel("data", Some(init.clone()))?;
        if negotiated {
            answerer.pc.create_data_channel("data", Some(init))?;
        }
        let offer = offerer.pc.create_offer(None)?;
        offerer.pc.set_local_description(now, offer.clone())?;
        answerer.pc.set_remote_description(now, offer)?;
        let answer = answerer.pc.create_answer(None)?;
        answerer.pc.set_local_description(now, answer.clone())?;
        offerer.pc.set_remote_description(now, answer)?;
        Ok(Self {
            start: now,
            now,
            offerer,
            answerer,
        })
    }

    /// Runs both peers until each has seen its channel open, and returns how long that took on
    /// the virtual clock after both had connected over ICE.
    fn open(&mut self) -> Result<Duration> {
        for _ in 0..MAX_TURNS {
            assert!(
                self.now.duration_since(self.start) < DEADLINE,
                "the channel did not open"
            );
            let written = self.offerer.turn(self.now)?;
            self.answerer.deliver(self.offerer.addr, written, self.now);
            let written = self.answerer.turn(self.now)?;
            self.offerer.deliver(self.answerer.addr, written, self.now);
            if self.offerer.opened && self.answerer.opened {
                let connected = [self.offerer.ice_connected, self.answerer.ice_connected]
                    .into_iter()
                    .map(|at| at.expect("a peer with an open channel has connected"))
                    .max()
                    .expect("two peers");
                return Ok(self.now.duration_since(connected));
            }
            if !self.offerer.inbox.is_empty() || !self.answerer.inbox.is_empty() {
                continue;
            }
            self.offerer.assert_nothing_stranded(self.now);
            self.answerer.assert_nothing_stranded(self.now);
            let next = [
                self.offerer.pc.poll_timeout(),
                self.answerer.pc.poll_timeout(),
            ]
            .into_iter()
            .flatten()
            .min()
            .expect("a connecting peer has a deadline");
            self.now = self.now.max(next);
            self.offerer.pc.handle_timeout(self.now)?;
            self.answerer.pc.handle_timeout(self.now)?;
        }
        panic!("the channel did not open in {MAX_TURNS} turns");
    }
}

fn run(negotiated: bool, port: u16) -> Result<()> {
    let mut pair = Pair::new(negotiated, port)?;
    // Over a lossless link, the handshakes after ICE need no timer, so the clock stays put.
    let took = pair.open()?;
    assert_eq!(
        Duration::ZERO,
        took,
        "opening took {took:?} after ICE connected, so it waited for a timer"
    );
    pair.offerer.pc.close()?;
    pair.answerer.pc.close()?;
    Ok(())
}

#[test]
fn an_announced_channel_opens_without_waiting_for_a_timer() -> Result<()> {
    run(false, 50040)
}

#[test]
fn a_negotiated_channel_opens_without_waiting_for_a_timer() -> Result<()> {
    run(true, 50042)
}
