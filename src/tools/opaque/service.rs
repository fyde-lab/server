use opaque_ke::ciphersuite::CipherSuite;
use opaque_ke::rand::rngs::OsRng;
use opaque_ke::{
    CredentialFinalization, CredentialRequest, RegistrationRequest, RegistrationUpload,
    ServerLogin, ServerLoginParameters, ServerRegistration, ServerSetup,
};

use super::{OpaqueError, OpaqueServer, Result};

/// The concrete OPAQUE ciphersuite used across the fyde protocol: the
/// ristretto255 group for both the OPRF and the key exchange, SHA-512 as
/// the key-exchange hash (3DH), and Argon2id as the key-stretching
/// function. The `Ksf` type must match what the client uses (see
/// `../../../../sdk/CLAUDE.md`'s users crypto section) for registration and
/// login to compute the same record, even though the server side of the
/// protocol never actually invokes it — key stretching in OPAQUE only ever
/// happens client-side.
pub struct FydeCipherSuite;

impl CipherSuite for FydeCipherSuite {
    type OprfCs = opaque_ke::Ristretto255;
    type KeyExchange = opaque_ke::TripleDh<opaque_ke::Ristretto255, sha2::Sha512>;
    type Ksf = opaque_ke::argon2::Argon2<'static>;
}

fn protocol_err(err: impl std::fmt::Display) -> OpaqueError {
    OpaqueError::Protocol(err.to_string())
}

/// For a message the client sent that doesn't deserialize.
fn invalid_message(err: impl std::fmt::Display) -> OpaqueError {
    OpaqueError::InvalidMessage(err.to_string())
}

/// The default [`OpaqueServer`] implementation, backed by real `opaque-ke`
/// cryptographic operations against a persistent [`ServerSetup`] (see
/// [`super::load_or_create_server_setup`]).
pub struct DefaultOpaqueServer {
    server_setup: ServerSetup<FydeCipherSuite>,
}

impl DefaultOpaqueServer {
    pub fn new(server_setup: ServerSetup<FydeCipherSuite>) -> Self {
        Self { server_setup }
    }
}

impl OpaqueServer for DefaultOpaqueServer {
    fn registration_start(&self, credential_identifier: &[u8], request: &[u8]) -> Result<Vec<u8>> {
        let request = RegistrationRequest::deserialize(request).map_err(invalid_message)?;

        let result = ServerRegistration::start(&self.server_setup, request, credential_identifier)
            .map_err(protocol_err)?;

        Ok(result.message.serialize().to_vec())
    }

    fn registration_finish(&self, upload: &[u8]) -> Result<Vec<u8>> {
        let upload = RegistrationUpload::deserialize(upload).map_err(invalid_message)?;

        Ok(ServerRegistration::<FydeCipherSuite>::finish(upload)
            .serialize()
            .to_vec())
    }

    fn login_start(
        &self,
        credential_identifier: &[u8],
        record: Option<&[u8]>,
        request: &[u8],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let record = record
            .map(ServerRegistration::<FydeCipherSuite>::deserialize)
            .transpose()
            .map_err(protocol_err)?;
        let request = CredentialRequest::deserialize(request).map_err(invalid_message)?;

        let mut rng = OsRng;
        let result = ServerLogin::start(
            &mut rng,
            &self.server_setup,
            record,
            request,
            credential_identifier,
            ServerLoginParameters::default(),
        )
        .map_err(protocol_err)?;

        let response = result.message.serialize().to_vec();
        let state = result.state.serialize().to_vec();

        Ok((response, state))
    }

    fn login_finish(&self, state: &[u8], finalization: &[u8]) -> Result<()> {
        let state = ServerLogin::<FydeCipherSuite>::deserialize(state).map_err(protocol_err)?;
        let finalization =
            CredentialFinalization::deserialize(finalization).map_err(protocol_err)?;

        state
            .finish(finalization, ServerLoginParameters::default())
            .map(|_| ())
            .map_err(|_| OpaqueError::InvalidLogin)
    }
}

#[cfg(test)]
mod tests {
    use opaque_ke::{
        ClientLogin, ClientLoginFinishParameters, ClientRegistration,
        ClientRegistrationFinishParameters, CredentialResponse, RegistrationResponse,
    };

    use super::*;

    fn server() -> DefaultOpaqueServer {
        let mut rng = OsRng;
        DefaultOpaqueServer::new(ServerSetup::<FydeCipherSuite>::new(&mut rng))
    }

    /// Drives a full client-side registration against `server`, returning
    /// the opaque record the server would persist. Uses `opaque-ke`'s default
    /// client parameters (`Argon2::default()` as the KSF) rather than the
    /// SDK's tuned ones: key stretching is a client-only concern this module
    /// never touches — see `FydeCipherSuite`'s doc comment.
    fn register(server: &DefaultOpaqueServer, username: &str, password: &str) -> Vec<u8> {
        let mut rng = OsRng;
        let start =
            ClientRegistration::<FydeCipherSuite>::start(&mut rng, password.as_bytes()).unwrap();

        let response_bytes = server
            .registration_start(username.as_bytes(), &start.message.serialize())
            .unwrap();

        let finish = start
            .state
            .finish(
                &mut rng,
                password.as_bytes(),
                RegistrationResponse::deserialize(&response_bytes).unwrap(),
                ClientRegistrationFinishParameters::default(),
            )
            .unwrap();

        server
            .registration_finish(&finish.message.serialize())
            .unwrap()
    }

    #[test]
    fn registration_start_is_independent_of_registration_finish() {
        let server = server();
        let mut rng = OsRng;
        let start =
            ClientRegistration::<FydeCipherSuite>::start(&mut rng, b"correct horse battery staple")
                .unwrap();

        // Calling `registration_start` twice for the same request produces
        // usable responses both times: there's no server-side state tying
        // a specific `registration_start` call to a later `registration_finish`.
        let first = server
            .registration_start(b"alice", &start.message.serialize())
            .unwrap();
        let second = server
            .registration_start(b"alice", &start.message.serialize())
            .unwrap();

        assert!(!first.is_empty());
        assert!(!second.is_empty());
    }

    #[test]
    fn login_succeeds_with_the_registered_password() {
        let server = server();
        let record = register(&server, "alice", "correct horse battery staple");

        let mut rng = OsRng;
        let login_start =
            ClientLogin::<FydeCipherSuite>::start(&mut rng, b"correct horse battery staple")
                .unwrap();

        let (response_bytes, state_bytes) = server
            .login_start(b"alice", Some(&record), &login_start.message.serialize())
            .unwrap();

        let login_finish = login_start
            .state
            .finish(
                &mut rng,
                b"correct horse battery staple",
                CredentialResponse::deserialize(&response_bytes).unwrap(),
                ClientLoginFinishParameters::default(),
            )
            .unwrap();

        server
            .login_finish(&state_bytes, &login_finish.message.serialize())
            .unwrap();
    }

    #[test]
    fn login_fails_with_the_wrong_password() {
        let server = server();
        let record = register(&server, "alice", "correct horse battery staple");

        let mut rng = OsRng;
        let login_start =
            ClientLogin::<FydeCipherSuite>::start(&mut rng, b"wrong password").unwrap();

        let (response_bytes, _state_bytes) = server
            .login_start(b"alice", Some(&record), &login_start.message.serialize())
            .unwrap();

        // The client detects the mismatch itself, before producing a
        // finalization message to send back.
        let result = login_start.state.finish(
            &mut rng,
            b"wrong password",
            CredentialResponse::deserialize(&response_bytes).unwrap(),
            ClientLoginFinishParameters::default(),
        );

        assert!(result.is_err());
    }

    #[test]
    fn login_finish_rejects_a_tampered_finalization() {
        let server = server();
        let record = register(&server, "alice", "correct horse battery staple");

        let mut rng = OsRng;
        let login_start =
            ClientLogin::<FydeCipherSuite>::start(&mut rng, b"correct horse battery staple")
                .unwrap();
        let (response_bytes, state_bytes) = server
            .login_start(b"alice", Some(&record), &login_start.message.serialize())
            .unwrap();
        let login_finish = login_start
            .state
            .finish(
                &mut rng,
                b"correct horse battery staple",
                CredentialResponse::deserialize(&response_bytes).unwrap(),
                ClientLoginFinishParameters::default(),
            )
            .unwrap();

        let mut tampered = login_finish.message.serialize().to_vec();
        *tampered.last_mut().unwrap() ^= 0xFF;

        let err = server.login_finish(&state_bytes, &tampered).unwrap_err();

        assert!(matches!(
            err,
            OpaqueError::InvalidLogin | OpaqueError::Protocol(_)
        ));
    }

    #[test]
    fn login_for_an_unknown_username_still_returns_a_response() {
        let server = server();

        let mut rng = OsRng;
        let login_start =
            ClientLogin::<FydeCipherSuite>::start(&mut rng, b"whatever password").unwrap();

        let result = server.login_start(b"nobody", None, &login_start.message.serialize());

        assert!(result.is_ok());
    }

    #[test]
    fn a_malformed_client_message_is_an_invalid_message() {
        let server = server();
        let garbage = [0xffu8; 7];

        let registration_start = server.registration_start(b"alice", &garbage).unwrap_err();
        let registration_finish = server.registration_finish(&garbage).unwrap_err();
        let login_start = server.login_start(b"alice", None, &garbage).unwrap_err();

        for err in [registration_start, registration_finish, login_start] {
            assert!(matches!(err, OpaqueError::InvalidMessage(_)), "{err:?}");
        }
    }
}
