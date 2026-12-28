use std::io;

use flub::Error;
use quinn_proto::{
   ConfigError,
   ConnectError,
   ReadError,
   WriteError,
   crypto::rustls::NoInitialCipherSuite,
};

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
   #[error("socket setup failed")]
   Socket(#[source] io::Error),
   #[error("receiving datagrams failed")]
   Receive(#[source] io::Error),
   #[error("sending datagrams failed")]
   Send(#[source] io::Error),
   #[error("waiting for socket readiness failed")]
   Poll(#[source] io::Error),
   #[error("transport parameter rejected")]
   Config(#[source] ConfigError),
   #[error("connection attempt failed")]
   Connect(#[source] ConnectError),
   #[error("TLS configuration rejected")]
   Tls(#[source] rustls::Error),
   #[error("TLS configuration lacks the QUIC initial cipher suite")]
   InitialCipherSuite(#[source] NoInitialCipherSuite),
   #[error("signing key exposes no public key")]
   PublicKey,
   #[error("unknown congestion controller {0:?}")]
   Congestion(String),
   #[error("reading a stream failed")]
   Read(#[source] ReadError),
   #[error("writing a stream failed")]
   Write(#[source] WriteError),
   #[error("forwarding socket setup failed")]
   Forward(#[source] io::Error),
   #[error("data ended early or has the wrong shape")]
   Truncated,
   #[error("invalid base64")]
   Base64,
   #[error("unsupported key type")]
   KeyType,
   #[error("not an unencrypted OpenSSH ed25519, ECDSA or RSA private key")]
   PrivateKey,
   #[error("an RSA host key has 2048 to 4096 bits, and this one has {0}")]
   RsaSize(usize),
   #[error("signature does not verify")]
   Signature,
   #[error("talking to the SSH agent failed")]
   Agent(#[source] io::Error),
   #[error("the SSH agent refused the request")]
   AgentRefused,
   #[error("peer presented no key of a usable type")]
   PeerKey,
   #[error("TLS exporter is unavailable")]
   Exporter,
   #[error("control frame is oversized or unknown")]
   Frame,
   #[error("reading the account database failed")]
   Passwd(#[source] io::Error),
   #[error("reading authorized keys failed")]
   AuthorizedKeys(#[source] io::Error),
   #[error("could not resolve host {0}")]
   Resolve(String),
   #[error("connection timed out")]
   Timeout,
   #[error("host key check failed: {0}")]
   HostKey(String),
   #[error("authentication failed: {0}")]
   Auth(String),
   #[error("connection closed: {0}")]
   Closed(String),
   #[error("session failed: {0}")]
   Session(String),
   #[error("invalid configuration: {0}")]
   ConfigOption(String),
}
