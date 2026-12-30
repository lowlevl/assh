use assh::{
    Result,
    side::{client::Client, server::Server},
};
use assh_auth::{handler, request};
use async_compat::CompatExt;
use tokio::io::BufStream;

mod cookie;

async fn run_auth_pair<H, R>(handler: H, request: R) -> Result<(), Box<dyn std::error::Error>>
where
    H: assh::service::Handler<Err = assh::Error>,
    R: assh::service::Request<Err = assh::Error>,
{
    let duplex = tokio::io::duplex(ssh_packet::Packet::MAX_SIZE * 16);

    tokio::try_join!(
        async {
            let server = Server {
                keys: vec![
                    ssh_key::private::PrivateKey::random(
                        &mut rand::rng(),
                        ssh_key::Algorithm::Ed25519,
                    )
                    .unwrap(),
                ],
                ..Default::default()
            };
            let server = assh::Session::new(BufStream::new(duplex.0).compat(), server).await?;

            server.handle(handler).await
        },
        async {
            let client = Client::default();
            let client = assh::Session::new(BufStream::new(duplex.1).compat(), client).await?;

            client.request(request).await
        },
    )?;

    Ok(())
}

#[tokio::test]
async fn basic_none() -> Result<(), Box<dyn std::error::Error>> {
    let cookie0 = cookie::Cookie::default();
    let cookie1 = cookie::Cookie::default();

    run_auth_pair(
        handler::Auth::new(cookie0.clone()).none(|_| handler::none::Response::Accept),
        request::Auth::new("user", cookie1.clone()),
    )
    .await?;

    assert!(
        cookie0.is_flagged(),
        "Authentication handling did not succeed"
    );
    assert!(
        cookie1.is_flagged(),
        "Authentication request did not succeed"
    );

    Ok(())
}

struct MultiPasswordClient {
    username: &'static str,
    passwords: Vec<&'static str>,
    cookie: cookie::Cookie,
}

impl assh::service::Request for MultiPasswordClient {
    type Err = assh::Error;
    type Ok<IO: assh::Pipe, S: assh::side::Side> = ();

    const SERVICE_NAME: ssh_packet::arch::Ascii<'static> = ssh_packet::arch::ascii!("ssh-userauth");

    async fn on_accept<IO, S>(
        &mut self,
        session: assh::Session<IO, S>,
    ) -> Result<Self::Ok<IO, S>, Self::Err>
    where
        IO: assh::Pipe,
        S: assh::side::Side,
    {
        use ssh_packet::userauth;

        session
            .send(&userauth::Request {
                username: self.username.into(),
                service_name: <cookie::Cookie as assh::service::Request>::SERVICE_NAME,
                method: userauth::Method::None,
            })
            .await?;

        let failure = session.recv().await?.to::<userauth::Failure>().unwrap();
        let continue_methods: Vec<_> = failure.continue_with.into_iter().collect();
        assert!(
            continue_methods.contains(&userauth::Method::PASSWORD),
            "expected `password` in continue_with, got {continue_methods:?}"
        );
        assert!(
            !continue_methods.contains(&userauth::Method::NONE),
            "did not expect `none` in continue_with, got {continue_methods:?}"
        );

        for (idx, password) in self.passwords.iter().enumerate() {
            session
                .send(&userauth::Request {
                    username: self.username.into(),
                    service_name: <cookie::Cookie as assh::service::Request>::SERVICE_NAME,
                    method: userauth::Method::Password {
                        password: (*password).into(),
                        new: None,
                    },
                })
                .await?;

            let response = session.recv().await?;
            if response.to::<userauth::Success>().is_ok() {
                return self.cookie.on_accept(session).await;
            }

            let failure = response.to::<userauth::Failure>().unwrap();
            let continue_methods: Vec<_> = failure.continue_with.into_iter().collect();
            assert!(
                continue_methods.contains(&userauth::Method::PASSWORD),
                "expected `password` in continue_with after attempt #{idx}, got {continue_methods:?}"
            );
        }

        panic!("exhausted passwords without authentication succeeding");
    }
}

#[tokio::test]
async fn password_retry_after_failure() -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let cookie0 = cookie::Cookie::default();
    let cookie1 = cookie::Cookie::default();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_handler = calls.clone();

    run_auth_pair(
        handler::Auth::new(cookie0.clone()).password(move |user, password, _| {
            calls_handler.fetch_add(1, Ordering::Relaxed);
            if user == "foo" && password == "bar" {
                handler::password::Response::Accept
            } else {
                handler::password::Response::Reject
            }
        }),
        MultiPasswordClient {
            username: "foo",
            passwords: vec!["wrong1", "wrong2", "bar"],
            cookie: cookie1.clone(),
        },
    )
    .await?;

    assert_eq!(calls.load(Ordering::Relaxed), 3);
    assert!(
        cookie0.is_flagged(),
        "Authentication handling did not succeed"
    );
    assert!(
        cookie1.is_flagged(),
        "Authentication request did not succeed"
    );

    Ok(())
}

#[tokio::test]
async fn none_rejected_allows_password_retry() -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let cookie0 = cookie::Cookie::default();
    let cookie1 = cookie::Cookie::default();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_handler = calls.clone();

    run_auth_pair(
        handler::Auth::new(cookie0.clone())
            .none(|_| handler::none::Response::Reject)
            .password(move |user, password, _| {
                calls_handler.fetch_add(1, Ordering::Relaxed);
                if user == "foo" && password == "bar" {
                    handler::password::Response::Accept
                } else {
                    handler::password::Response::Reject
                }
            }),
        MultiPasswordClient {
            username: "foo",
            passwords: vec!["wrong", "bar"],
            cookie: cookie1.clone(),
        },
    )
    .await?;

    assert_eq!(calls.load(Ordering::Relaxed), 2);
    assert!(
        cookie0.is_flagged(),
        "Authentication handling did not succeed"
    );
    assert!(
        cookie1.is_flagged(),
        "Authentication request did not succeed"
    );

    Ok(())
}

struct MultiPublickeyClient {
    username: &'static str,
    keys: Vec<ssh_key::PrivateKey>,
    cookie: cookie::Cookie,
}

impl assh::service::Request for MultiPublickeyClient {
    type Err = assh::Error;
    type Ok<IO: assh::Pipe, S: assh::side::Side> = ();

    const SERVICE_NAME: ssh_packet::arch::Ascii<'static> = ssh_packet::arch::ascii!("ssh-userauth");

    async fn on_accept<IO, S>(
        &mut self,
        session: assh::Session<IO, S>,
    ) -> Result<Self::Ok<IO, S>, Self::Err>
    where
        IO: assh::Pipe,
        S: assh::side::Side,
    {
        use ssh_packet::{crypto::signature, userauth};

        let service_name = <cookie::Cookie as assh::service::Request>::SERVICE_NAME;

        for (idx, key) in self.keys.iter().enumerate() {
            let key_algorithm = key.algorithm();
            let algorithm = key_algorithm.as_str().as_bytes().into();
            let blob = key.public_key().to_bytes()?.into();

            session
                .send(&userauth::Request {
                    username: self.username.into(),
                    service_name: service_name.as_borrow(),
                    method: userauth::Method::Publickey {
                        algorithm,
                        blob,
                        signature: None,
                    },
                })
                .await?;

            let userauth::PkOk { algorithm, blob } = session.recv().await?.to()?;
            let sig = signature::Publickey {
                session_id: session.session_id().unwrap().into(),
                username: self.username.into(),
                service_name: service_name.as_borrow(),
                algorithm: algorithm.as_borrow(),
                blob: blob.as_borrow(),
            }
            .sign(key);
            let sig_bytes = Vec::<u8>::try_from(sig)?;

            session
                .send(&userauth::Request {
                    username: self.username.into(),
                    service_name: service_name.as_borrow(),
                    method: userauth::Method::Publickey {
                        algorithm,
                        blob,
                        signature: Some(sig_bytes.into()),
                    },
                })
                .await?;

            let response = session.recv().await?;
            if response.to::<userauth::Success>().is_ok() {
                return self.cookie.on_accept(session).await;
            }

            let failure = response.to::<userauth::Failure>().unwrap();
            let continue_methods: Vec<_> = failure.continue_with.into_iter().collect();
            assert!(
                continue_methods.contains(&userauth::Method::PUBLICKEY),
                "expected `publickey` in continue_with after attempt #{idx}, got {continue_methods:?}"
            );
        }

        panic!("exhausted public keys without authentication succeeding");
    }
}

#[tokio::test]
async fn publickey_retry_after_failure() -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let rejected_key =
        ssh_key::private::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519)
            .unwrap();
    let accepted_key =
        ssh_key::private::PrivateKey::random(&mut rand::rng(), ssh_key::Algorithm::Ed25519)
            .unwrap();
    let expected_pubkey = accepted_key.public_key().clone();

    let cookie0 = cookie::Cookie::default();
    let cookie1 = cookie::Cookie::default();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_handler = calls.clone();

    run_auth_pair(
        handler::Auth::new(cookie0.clone()).publickey(move |_user, key| {
            calls_handler.fetch_add(1, Ordering::Relaxed);
            if key == expected_pubkey {
                handler::publickey::Response::Accept
            } else {
                handler::publickey::Response::Reject
            }
        }),
        MultiPublickeyClient {
            username: "foo",
            keys: vec![rejected_key, accepted_key],
            cookie: cookie1.clone(),
        },
    )
    .await?;

    assert_eq!(calls.load(Ordering::Relaxed), 2);
    assert!(
        cookie0.is_flagged(),
        "Authentication handling did not succeed"
    );
    assert!(
        cookie1.is_flagged(),
        "Authentication request did not succeed"
    );

    Ok(())
}
