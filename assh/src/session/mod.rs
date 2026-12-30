use std::{
    any::TypeId,
    io,
    pin::Pin,
    sync::{Mutex, MutexGuard},
    task,
};

use futures::{
    AsyncBufRead, AsyncWrite, AsyncWriteExt, FutureExt, SinkExt, StreamExt, stream::Peekable,
};
use ssh_packet::{
    IntoPacket, Packet,
    arch::{Utf8, id::Id},
    trans::{
        Debug, Disconnect, DisconnectReason, Ignore, KexInit, NewKeys, ServiceAccept,
        ServiceRequest, Unimplemented,
    },
};

use crate::{
    core::{
        Core,
        algorithm::kex::{self, Exchange},
        rx, tx,
    },
    error::{DisconnectedError, Error, Result},
};

pub mod service;
pub mod side;

// TODO: (feature) Handle extension negotiation described in RFC8308.
// TODO: (reliability) Fix rekeying, it expects the packet right away while we are not sure the peer is that fast.

// FIXME: redo documentation.

/// A trait alias for something _pipe-alike_, implementing [`AsyncBufRead`] and [`AsyncWrite`].
pub trait Pipe: AsyncBufRead + AsyncWrite + Unpin + Send + Sync + 'static {}
impl<T: AsyncBufRead + AsyncWrite + Unpin + Send + Sync + 'static> Pipe for T {}

#[derive(Default, Debug)]
enum State<S: side::Side> {
    /// The session is idling and ready to send and receive messages.
    #[default]
    Idle,

    /// The session is disconnected or sending it's disconnect.
    Disconnected { sent: bool, err: DisconnectedError },

    /// A key-exchange is pending, we need to exchange our [`KexInit`]
    /// messages to proceed to the key-exchange.
    KexInit {
        kexinit: Option<Box<kex::KexInit<'static>>>,
        peerkexinit: Option<Box<kex::KexInit<'static>>>,
    },

    /// A key-exchange is currently on-going.
    Kex(Box<S::Kex>),

    /// The key-exchange successfully completed, we're awaiting
    /// to exchange the `NewKeys` messages to update transports.
    NewKeys {
        sent: bool,
        recvd: bool,

        rx: Box<rx::Transport>,
        tx: Box<tx::Transport>,
    },
}

struct Inner<IO: Pipe, S: side::Side> {
    core: Peekable<Core<IO>>,
    state: State<S>,
}

/// A session wrapping a [`Pipe`] to handle **key-exchange** and **`SSH-TRANS`** layer messages.
pub struct Session<IO: Pipe, S: side::Side> {
    inner: Mutex<Inner<IO, S>>,
    config: S,

    peer_id: Id,
}

impl<IO, S> Session<IO, S>
where
    IO: Pipe,
    S: side::Side,
{
    /// Create a new [`Session`] from a [`Pipe`] stream,
    /// and some configuration.
    pub async fn new(mut pipe: IO, config: S) -> Result<Self> {
        config.id().to_writer(&mut pipe).await?;
        pipe.flush().await?;

        let peer_id = Id::from_reader(&mut pipe).await?;

        tracing::debug!("session started with peer `{peer_id}`");

        Ok(Self {
            inner: Inner {
                core: Core::new(
                    pipe,
                    TypeId::of::<S>() == TypeId::of::<side::server::Server>(),
                )
                .peekable(),
                state: Default::default(),
            }
            .into(),
            config,
            peer_id,
        })
    }

    /// Access the [`Id`] of the connected peer.
    pub fn peer_id(&self) -> &Id {
        &self.peer_id
    }

    /// Access initial exchange hash.
    pub fn session_id(&self) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .expect("the inner lock was poisoned")
            .core
            .get_ref()
            .session_id()
            .map(ToOwned::to_owned)
    }

    fn poll(&self, cx: &mut task::Context<'_>) -> task::Poll<Result<MutexGuard<'_, Inner<IO, S>>>> {
        //! NOTE: this pattern with an inner method is to force the developper to think about
        //! all the cases, it prevents using `?` or `futures::ready!` and corrupting
        //! the state by reverting to `Idle` in the midle of something.
        //!
        //! It calls for a more verbose state-machine, ensuring the state is as desired when
        //! handling errors and `task::Poll::Pending`.

        let mut inner = self.inner.lock().expect("the inner lock was poisoned");

        let state = std::mem::take(&mut inner.state);
        let (poll, state) = self.poll_inner(cx, &mut inner.core, state);

        inner.state = state;

        poll.map_ok(|_| inner)
    }

    fn poll_inner(
        &self,
        cx: &mut task::Context<'_>,
        core: &mut Peekable<Core<IO>>,
        mut state: State<S>,
    ) -> (task::Poll<Result<()>>, State<S>) {
        /// Syntactic sugar that provides the same functionality
        /// as `futures::ready!` in a way that works with this method.
        macro_rules! rdy {
            ($polled:expr) => {{
                let task::Poll::Ready(res) = $polled else {
                    break (task::Poll::Pending, state);
                };

                res
            }};
        }

        loop {
            let _span = tracing::trace_span!("polling", state = ?state).entered();

            match state {
                State::Idle if core.get_ref().rekeyable() => {
                    tracing::trace!("session is rekeyable, sending kex");

                    state = State::KexInit {
                        kexinit: None,
                        peerkexinit: None,
                    };
                }

                State::Idle => {
                    if let task::Poll::Ready(Some(res)) = Pin::new(&mut *core).poll_peek(cx) {
                        // NOTE: ignoring EOF
                        match res {
                            Err(_) => {
                                let err = rdy!(core.poll_next_unpin(cx))
                                    .expect("unexpected eof when it was verified it wasn't")
                                    .expect_err("unexpected Ok when it was a verified error");

                                break (task::Poll::Ready(Err(err)), state);
                            }

                            Ok(msg) => {
                                let packet = Packet(msg.to_vec());

                                if let Ok(Disconnect {
                                    reason,
                                    description,
                                    ..
                                }) = packet.to()
                                {
                                    rdy!(core.poll_next_unpin(cx)); // FIXME: urghs

                                    tracing::info!(
                                        "peer disconnected with `{reason:?}`: {description}"
                                    );

                                    state = State::Disconnected {
                                        sent: false,
                                        err: DisconnectedError::them(reason, description),
                                    };
                                } else if let Ok(Ignore { data }) = packet.to() {
                                    rdy!(core.poll_next_unpin(cx)); // FIXME: urghs

                                    tracing::debug!(
                                        "received an 'ignore' message with length {}",
                                        data.len()
                                    );
                                } else if let Ok(Unimplemented { seq }) = packet.to() {
                                    rdy!(core.poll_next_unpin(cx)); // FIXME: urghs

                                    tracing::debug!(
                                        "received an 'unimplemented' message about packet #{seq}"
                                    );
                                } else if let Ok(Debug { message, .. }) = packet.to() {
                                    rdy!(core.poll_next_unpin(cx)); // FIXME: urghs

                                    tracing::debug!("received a 'debug' message: {message}");
                                } else if let Ok(peerkexinit) = packet.to::<KexInit>() {
                                    rdy!(core.poll_next_unpin(cx)); // FIXME: urghs

                                    tracing::debug!("received peer 'kexinit' while idling");

                                    state = State::KexInit {
                                        kexinit: None,
                                        peerkexinit: Some(peerkexinit.into()),
                                    };
                                } else {
                                    break (task::Poll::Ready(Ok(())), state);
                                }
                            }
                        }
                    } else {
                        break (task::Poll::Ready(Ok(())), state);
                    }
                }

                State::Disconnected {
                    sent: ref mut sent @ false,
                    ref err,
                    ..
                } => {
                    rdy!(core.poll_ready_unpin(cx))
                        .and_then(|_| {
                            tracing::trace!("sending disconnect message");

                            core.start_send_unpin(&Disconnect::from(err.clone()).into_packet())
                        })
                        .inspect_err(|err| {
                            tracing::error!("while sending disconnect message: {err}")
                        })
                        .ok();

                    *sent = true;
                }

                State::Disconnected { ref err, .. } => {
                    rdy!(core.poll_close_unpin(cx))
                        .inspect_err(|err| tracing::error!("while closing session: {err}"))
                        .ok();

                    tracing::trace!("session successfully closed");

                    break (task::Poll::Ready(Err(err.clone().into())), state);
                }

                State::KexInit {
                    kexinit: ref mut kexinit @ None,
                    ..
                } => {
                    match rdy!(core.poll_ready_unpin(cx)).and_then(|_| {
                        let init = self.config.kexinit();
                        core.start_send_unpin(&init.into_packet())?;

                        tracing::trace!("sending kexinit to peer");

                        Ok(init)
                    }) {
                        Ok(init) => *kexinit = Some(init.into()),
                        Err(err) => {
                            state = State::Disconnected {
                                sent: false,
                                err: DisconnectedError::us(
                                    DisconnectReason::ConnectionLost,
                                    format!("couldn't send kexinit: {err}").into(),
                                ),
                            };
                        }
                    }
                }

                State::KexInit {
                    kexinit: Some(_),
                    peerkexinit: ref mut peerkexinit @ None,
                } => {
                    if let Err(err) = rdy!(core.poll_flush_unpin(cx)) {
                        state = State::Disconnected {
                            sent: false,
                            err: DisconnectedError::us(
                                DisconnectReason::ConnectionLost,
                                format!("error occured while flushing kexinit: {err}").into(),
                            ),
                        };

                        continue;
                    }

                    match rdy!(Pin::new(&mut *core).poll_peek(cx)) {
                        None => {
                            state = State::Disconnected {
                                sent: false,
                                err: DisconnectedError::us(
                                    DisconnectReason::ConnectionLost,
                                    "connection closed while receiving kexinit".into(),
                                ),
                            };
                        }

                        Some(Err(err)) => {
                            state = State::Disconnected {
                                sent: false,
                                err: DisconnectedError::us(
                                    DisconnectReason::ConnectionLost,
                                    format!("unable to receive kexinit: {err}").into(),
                                ),
                            };
                        }

                        Some(Ok(bytes)) => match Packet(bytes.to_vec()).to::<KexInit>() {
                            Ok(kexinit) => {
                                rdy!(core.poll_next_unpin(cx)); // FIXME: urghs

                                tracing::trace!("received peer's 'kexinit' after sending ours");

                                *peerkexinit = Some(kexinit.into());
                            }

                            Err(_) => {
                                break (task::Poll::Ready(Ok(())), state);
                            }
                        },
                    }
                }

                State::KexInit {
                    kexinit: Some(kexinit),
                    peerkexinit: Some(peerkexinit),
                } => {
                    tracing::trace!("initiating key-exchange");

                    match self
                        .config
                        .kex(*kexinit, *peerkexinit, self.peer_id().clone())
                    {
                        Ok(kex) => state = State::Kex(kex.into()),
                        Err(err) => {
                            state = State::Disconnected {
                                sent: false,
                                err: DisconnectedError::us(
                                    DisconnectReason::KeyExchangeFailed,
                                    format!("failed to negociate algorithms: {err}").into(),
                                ),
                            };
                        }
                    }
                }

                State::Kex(ref mut kex) => {
                    if let Err(err) = rdy!(core.poll_flush_unpin(cx)) {
                        state = State::Disconnected {
                            sent: false,
                            err: DisconnectedError::us(
                                DisconnectReason::ConnectionLost,
                                format!("error occured while flushing kexinit: {err}").into(),
                            ),
                        };

                        continue;
                    }

                    tracing::trace!("polling key-exchange");

                    match rdy!(kex.poll(cx, core)) {
                        Ok((rx, tx)) => {
                            state = State::NewKeys {
                                sent: false,
                                recvd: false,
                                rx: rx.into(),
                                tx: tx.into(),
                            }
                        }

                        Err(err) => {
                            state = State::Disconnected {
                                sent: false,
                                err: DisconnectedError::us(
                                    DisconnectReason::KeyExchangeFailed,
                                    format!("key-exchange failed: {err}").into(),
                                ),
                            };
                        }
                    }
                }

                State::NewKeys {
                    sent: ref mut sent @ false,
                    ..
                } => {
                    match rdy!(core.poll_ready_unpin(cx))
                        .and_then(|_| core.start_send_unpin(&NewKeys.into_packet()))
                    {
                        Ok(_) => *sent = true,
                        Err(err) => {
                            state = State::Disconnected {
                                sent: false,
                                err: DisconnectedError::us(
                                    DisconnectReason::ConnectionLost,
                                    format!("couldn't send newkeys: {err}").into(),
                                ),
                            };
                        }
                    }
                }

                State::NewKeys {
                    recvd: ref mut recvd @ false,
                    ..
                } => {
                    if let Err(err) = rdy!(core.poll_flush_unpin(cx)) {
                        state = State::Disconnected {
                            sent: false,
                            err: DisconnectedError::us(
                                DisconnectReason::ConnectionLost,
                                format!("error occured while flushing newkeys: {err}").into(),
                            ),
                        };

                        continue;
                    }

                    match rdy!(core.poll_next_unpin(cx)) {
                        None => {
                            state = State::Disconnected {
                                sent: false,
                                err: DisconnectedError::us(
                                    DisconnectReason::ConnectionLost,
                                    "connection closed while receiving newkeys".into(),
                                ),
                            };
                        }

                        Some(Err(err)) => {
                            state = State::Disconnected {
                                sent: false,
                                err: DisconnectedError::us(
                                    DisconnectReason::ConnectionLost,
                                    format!("unable to receive newkeys: {err}").into(),
                                ),
                            };
                        }

                        Some(Ok(bytes)) => match Packet(bytes.to_vec()).to::<NewKeys>() {
                            Ok(_) => *recvd = true,

                            Err(err) => {
                                state = State::Disconnected {
                                    sent: false,
                                    err: DisconnectedError::us(
                                        DisconnectReason::ProtocolError,
                                        format!("expected newkeys but got something else: {err}")
                                            .into(),
                                    ),
                                };
                            }
                        },
                    }
                }

                State::NewKeys {
                    sent: true,
                    recvd: true,
                    rx,
                    tx,
                } => {
                    tracing::debug!(
                        "key-exchange succeeded, negociated algorithms:\nrx: {rx:?}\ntx: {tx:?}",
                    );

                    core.get_mut().set_transport(*rx, *tx);

                    state = State::Idle;
                }
            }
        }
    }

    /// Waits until the [`Session`] becomes readable,
    /// mainly to be used with [`Session::recv`] in [`futures::select`],
    /// since the `recv` method is **not cancel-safe**.
    pub async fn readable(&self) -> Result<()> {
        // FIXME: remove
        // FIXME: Drop AsyncBufRead requirement.

        futures::future::poll_fn(|cx| {
            let mut lock = self.inner.lock().expect("the inner lock was poisoned");
            let fut = lock.core.get_mut().fill_buf();

            futures::pin_mut!(fut);

            fut.poll_unpin(cx)
        })
        .await
    }

    /// Receive a _message_ from the connected peer.
    ///
    /// # Cancel safety
    /// This method is **not cancel-safe**, if used within a [`futures::select`] call,
    /// some data may be partially received.
    pub async fn recv(&self) -> Result<Packet> {
        futures::future::poll_fn(|cx| {
            let mut inner = futures::ready!(self.poll(cx))?;

            task::Poll::Ready(Ok(Packet(
                futures::ready!(inner.core.poll_next_unpin(cx))
                    .ok_or(Error::Io(io::ErrorKind::UnexpectedEof.into()))??
                    .to_vec(),
            )))
        })
        .await
    }

    /// Send a _message_ to the connected peer.
    pub async fn send(&self, message: impl IntoPacket) -> Result<()> {
        let mut message = Some(message.into_packet());

        futures::future::poll_fn(move |cx| {
            loop {
                let mut inner = loop {
                    let inner = futures::ready!(self.poll(cx))?;

                    if matches!(inner.state, State::Idle) {
                        break inner;
                    }

                    // FIXME: ???
                    tracing::warn!("busy waiting in ::send");
                };

                if message.is_some() {
                    futures::ready!(inner.core.poll_ready_unpin(cx))?;

                    inner.core.start_send_unpin(
                        &message
                            .take()
                            .expect("message already consumed")
                            .into_packet(),
                    )?;
                } else {
                    futures::ready!(inner.core.poll_flush_unpin(cx))?;

                    break task::Poll::Ready(Ok(()));
                }
            }
        })
        .await
    }

    /// Send a _disconnect message_ to the peer and shutdown the session.
    pub async fn disconnect(
        &self,
        reason: DisconnectReason,
        description: impl Into<Utf8<'static>>,
    ) -> Result<()> {
        self.inner
            .lock()
            .expect("the inner lock was poisoned")
            .state = State::Disconnected {
            sent: false,
            err: DisconnectedError::us(reason, description.into()),
        };

        std::mem::drop(futures::future::poll_fn(|cx| self.poll(cx)).await?);

        unreachable!("poll in Disconnected state always results in an error");
    }

    /// Handle a _service_ for the peer.
    pub async fn handle<H>(self, mut service: H) -> Result<H::Ok<IO, S>, H::Err>
    where
        H: service::Handler,
    {
        let packet = self.recv().await?;

        if let Ok(ServiceRequest { service_name }) = packet.to() {
            if service_name == H::SERVICE_NAME {
                self.send(&ServiceAccept { service_name }).await?;

                service.on_request(self).await
            } else {
                self.disconnect(
                    DisconnectReason::ServiceNotAvailable,
                    "requested service is unknown",
                )
                .await?;

                unreachable!("calling .disconnect() always results in an error");
            }
        } else {
            self.disconnect(
                DisconnectReason::ProtocolError,
                "unexpected message outside of a service request",
            )
            .await?;

            unreachable!("calling .disconnect() always results in an error");
        }
    }

    /// Request a _service_ from the peer.
    pub async fn request<R>(self, mut service: R) -> Result<R::Ok<IO, S>, R::Err>
    where
        R: service::Request,
    {
        self.send(&ServiceRequest {
            service_name: R::SERVICE_NAME,
        })
        .await?;

        let packet = self.recv().await?;
        if let Ok(ServiceAccept { service_name }) = packet.to() {
            if service_name == R::SERVICE_NAME {
                service.on_accept(self).await
            } else {
                self.disconnect(
                    DisconnectReason::ServiceNotAvailable,
                    "Accepted service is unknown",
                )
                .await?;

                unreachable!("calling .disconnect() always results in an error");
            }
        } else {
            self.disconnect(
                DisconnectReason::ProtocolError,
                "Unexpected message outside of a service response",
            )
            .await?;

            unreachable!("calling .disconnect() always results in an error");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Session,
        side::{client::Client, server::Server},
    };

    use async_std::net::TcpStream;
    use futures::io::BufReader;

    #[test]
    fn assert_session_is_send() {
        fn is_send<T: Send>() {}

        is_send::<Session<BufReader<TcpStream>, Client>>();
        is_send::<Session<BufReader<TcpStream>, Server>>();
    }

    #[test]
    fn assert_session_is_sync() {
        fn is_sync<T: Sync>() {}

        is_sync::<Session<BufReader<TcpStream>, Client>>();
        is_sync::<Session<BufReader<TcpStream>, Server>>();
    }
}
