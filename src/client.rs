//! Headless QUIC client for running multiplexed remote commands in-process.

use std::{
   collections::{
      BTreeMap,
      HashMap,
      VecDeque,
   },
   env,
   fs,
   net::SocketAddr,
   path::Path,
   sync::{
      Arc,
      atomic::{
         AtomicBool,
         AtomicU64,
         Ordering,
      },
      mpsc::{
         Receiver,
         Sender,
         channel,
      },
   },
   thread::{
      self,
      JoinHandle,
   },
   time::{
      Duration,
      Instant,
   },
};

use bytes::Bytes;
use quinn_proto::{
   Connection,
   ConnectionError,
   ConnectionHandle,
   Dir,
   Event,
   StreamEvent,
   StreamId,
   VarInt,
   WriteError,
};

use crate::{
   DEFAULT_PORT,
   auth::{
      Identity,
      KeySource,
      Request,
      beside,
      exporter,
      offer_keys,
   },
   certificate::Certificate,
   config::{
      Host,
      Target,
   },
   control::{
      Deframer,
      Message,
      Open,
      Outbox,
      Program,
   },
   error::Error,
   key::PublicKey,
   known_hosts::{
      KnownHosts,
      Trust,
   },
   pipe::Waker,
   tls,
   transport::{
      App,
      Congestion,
      INTERACTIVE_WINDOW,
      PROTOCOL_ERROR,
      Transport,
      drain,
   },
};

/// TLS server name, unused because the host key is checked directly.
const SERVER_NAME: &str = "quicsh";
/// Default connect and authentication timeout when SSH config leaves it unset.
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Default QUIC idle timeout for a headless client connection.
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(15);
/// How long the server keeps a piped session after a client disconnects.
const DEFAULT_SESSION_PATIENCE: Duration = Duration::from_secs(5);
/// Bytes of output received before confirming via `Message::Taken`.
const CONFIRM_STEP: u64 = 256 << 10;

/// Options for establishing a [`Client`] connection.
#[derive(Clone, Debug)]
pub struct ConnectOptions {
   /// Target host alias or `user@host`.
   pub target:          String,
   /// Connection and authentication timeout override.
   pub connect_timeout: Option<Duration>,
   /// QUIC idle timeout before the connection is considered lost.
   pub idle_timeout:    Duration,
   /// QUIC congestion controller.
   pub congestion:      Congestion,
}

impl ConnectOptions {
   /// Creates default options for connecting to `target` (`alias` or
   /// `user@host`).
   #[must_use]
   pub fn new<S>(target: S) -> Self
   where
      S: Into<String>,
   {
      Self {
         target:          target.into(),
         connect_timeout: None,
         idle_timeout:    DEFAULT_IDLE_TIMEOUT,
         congestion:      Congestion::Auto,
      }
   }

   /// Overrides the connect and authentication timeout.
   #[must_use]
   pub const fn connect_timeout(mut self, timeout: Duration) -> Self {
      self.connect_timeout = Some(timeout);
      self
   }
}

/// Events emitted by an active [`ExecStream`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecEvent {
   /// Standard output bytes.
   Stdout(Bytes),
   /// Standard error bytes.
   Stderr(Bytes),
   /// Remote command exit status.
   Exit(u32),
   /// Server error message for a session that failed to start.
   Failed(String),
}

/// One multiplexed command session on a [`Client`].
pub struct ExecStream {
   /// Server session label.
   session: u32,
   /// Output and exit events from the transport thread.
   events:  Receiver<ExecEvent>,
   /// Command channel to the transport thread.
   control: Sender<Cmd>,
   /// Event loop waker.
   waker:   Arc<Waker>,
}

impl ExecStream {
   /// Queues bytes for the remote command's standard input.
   ///
   /// # Errors
   ///
   /// Fails when the underlying connection has already closed.
   pub fn write_stdin(&self, data: &[u8]) -> Result<(), Error> {
      if !data.is_empty() {
         self.send_cmd(Cmd::Stdin(self.session, Some(Bytes::copy_from_slice(data))))?;
      }
      Ok(())
   }

   /// Sends EOF on the remote command's standard input stream.
   ///
   /// # Errors
   ///
   /// Fails when the underlying connection has already closed.
   pub fn close_stdin(&self) -> Result<(), Error> {
      self.send_cmd(Cmd::Stdin(self.session, None))
   }

   /// Receiver for stdout, stderr, and exit events from this session.
   #[must_use]
   pub const fn events(&self) -> &Receiver<ExecEvent> {
      &self.events
   }

   /// Sends `cmd` to the transport thread and wakes it.
   fn send_cmd(&self, cmd: Cmd) -> Result<(), Error> {
      self
         .control
         .send(cmd)
         .map_err(|_| Error::Closed("client loop stopped".to_owned()))?;
      self.waker.wake();
      Ok(())
   }
}

impl Drop for ExecStream {
   fn drop(&mut self) {
      let _ = self.control.send(Cmd::Close(self.session));
      self.waker.wake();
   }
}

/// Persistent authenticated QUIC connection to one `qshd` host supporting
/// multiplexed command streams without spawning `qsh`.
pub struct Client {
   /// Command channel to the background transport thread.
   control: Sender<Cmd>,
   /// Event loop waker.
   waker:   Arc<Waker>,
   /// Connection liveness flag.
   alive:   Arc<AtomicBool>,
   /// Latest smoothed RTT in nanoseconds (`0` before first sample).
   rtt_ns:  Arc<AtomicU64>,
   /// Background transport thread handle.
   worker:  Option<JoinHandle<()>>,
}

impl Client {
   /// Connects to the target host, verifies its host key, and authenticates.
   ///
   /// # Errors
   ///
   /// Fails on config, DNS, QUIC, host key, or authentication errors.
   pub fn connect(options: &ConnectOptions) -> Result<Self, Error> {
      let (resolved, addresses) = ResolvedTarget::resolve(options)?;
      let (waker, alive, rtt_ns) = (
         Arc::new(Waker::new()?),
         Arc::new(AtomicBool::new(false)),
         Arc::new(AtomicU64::new(0)),
      );
      let (cmd_tx, cmd_rx) = channel();
      let (ready_tx, ready_rx) = channel();
      let (t_waker, t_alive, t_rtt) = (Arc::clone(&waker), Arc::clone(&alive), Arc::clone(&rtt_ns));
      let (idle, congestion) = (options.idle_timeout, options.congestion);

      let worker = thread::Builder::new()
         .name(format!("quicsh-{}", resolved.host))
         .spawn(move || {
            run_loop(
               resolved,
               &addresses,
               (idle, congestion),
               (t_waker, &t_alive, t_rtt),
               (cmd_rx, ready_tx),
            );
         })
         .map_err(Error::Socket)?;

      match ready_rx.recv() {
         Ok(Ok(())) => {
            Ok(Self {
               control: cmd_tx,
               waker,
               alive,
               rtt_ns,
               worker: Some(worker),
            })
         },
         result => {
            let _ = worker.join();
            Err(match result {
               Ok(Err(error)) => error,
               _ => Error::Closed("client loop exited during connect".to_owned()),
            })
         },
      }
   }

   /// Opens a new multiplexed command stream on this connection.
   ///
   /// # Errors
   ///
   /// Fails when the connection is closed or the stream cannot be opened.
   pub fn exec<S>(&self, command: S) -> Result<ExecStream, Error>
   where
      S: Into<String>,
   {
      if !self.alive.load(Ordering::Acquire) {
         return Err(Error::Closed("connection is closed".to_owned()));
      }
      let (reply_tx, reply_rx) = channel();
      self
         .control
         .send(Cmd::Open(command.into(), reply_tx))
         .map_err(|_| Error::Closed("client loop stopped".to_owned()))?;
      self.waker.wake();

      let (session, events) = reply_rx
         .recv()
         .map_err(|_| Error::Closed("client loop stopped".to_owned()))??;
      Ok(ExecStream {
         session,
         events,
         control: self.control.clone(),
         waker: Arc::clone(&self.waker),
      })
   }

   /// Latest smoothed QUIC round-trip time, once measured.
   #[must_use]
   pub fn rtt(&self) -> Option<Duration> {
      let nanos = self.rtt_ns.load(Ordering::Relaxed);
      (nanos > 0).then(|| Duration::from_nanos(nanos))
   }
}

impl Drop for Client {
   fn drop(&mut self) {
      let _ = self.control.send(Cmd::Shutdown);
      self.waker.wake();
      if let Some(handle) = self.worker.take() {
         let _ = handle.join();
      }
   }
}

/// Resolved target parameters backed by the parsed SSH [`Host`] config.
struct ResolvedTarget {
   /// Resolved hostname or IP to dial.
   host:            String,
   /// Remote UDP port.
   port:            u16,
   /// Remote account name.
   user:            String,
   /// Parsed SSH config block for this host.
   config:          Host,
   /// Explicitly configured identity files.
   keys:            Vec<Identity>,
   /// Configured or companion user certificates.
   certificates:    Vec<Certificate>,
   /// Environment variables selected by `SendEnv`/`SetEnv`.
   environment:     Vec<(String, String)>,
   /// Per-address connect and authentication timeout.
   connect_timeout: Duration,
}

impl ResolvedTarget {
   /// Resolves target settings and candidate socket addresses from SSH config.
   fn resolve(options: &ConnectOptions) -> Result<(Self, Vec<SocketAddr>), Error> {
      let (inline_user, raw_alias) = match options.target.split_once('@') {
         Some((user, alias)) => (Some(user), alias),
         None => (None, options.target.as_str()),
      };
      let mut config = Host::default();
      let local_user = env::var("USER").unwrap_or_default();
      let target = Target {
         host:  raw_alias,
         user:  inline_user,
         local: &local_user,
      };
      if let Some(home) = env::var_os("HOME") {
         config.read(&Path::new(&home).join(".ssh/config"), target);
      }
      config.read(Path::new("/etc/ssh/ssh_config"), target);

      let port = config.port.as_deref().map_or(Ok(DEFAULT_PORT), |text| {
         text
            .parse::<u16>()
            .map_err(|_| Error::ConfigOption(format!("bad port {text} for {raw_alias}")))
      })?;
      let user = inline_user
         .map(str::to_owned)
         .or_else(|| config.user.take())
         .or_else(|| env::var("USER").ok())
         .ok_or_else(|| Error::ConfigOption("USER is not set".to_owned()))?;
      let host = config
         .hostname
         .take()
         .unwrap_or_else(|| raw_alias.to_owned());
      let addresses = config.address_family()?.resolve(&host, port)?;
      let keys: Vec<Identity> = config
         .identity_files
         .iter()
         .filter_map(|path| Identity::load(path).ok())
         .collect();
      let certificates = config
         .certificates
         .iter()
         .filter_map(|path| fs::read_to_string(path).ok()?.parse().ok())
         .chain(keys.iter().filter_map(|named| beside(&named.file)))
         .collect();
      let connect_timeout = options
         .connect_timeout
         .or_else(|| {
            config
               .connect_timeout
               .as_deref()?
               .trim()
               .parse::<u64>()
               .ok()
               .filter(|&secs| secs > 0)
               .map(Duration::from_secs)
         })
         .unwrap_or(DEFAULT_CONNECT_TIMEOUT);
      let environment = config.environment()?;

      Ok((
         Self {
            host,
            port,
            user,
            config,
            keys,
            certificates,
            environment,
            connect_timeout,
         },
         addresses,
      ))
   }

   /// Host name used for `known_hosts` lookups and host certificate checks.
   fn named_host(&self) -> &str {
      self.config.alias.as_deref().unwrap_or(&self.host)
   }

   /// Whether `StrictHostKeyChecking` allows recording unknown host keys.
   fn accept_new(&self) -> bool {
      self.config.strict.as_deref().is_some_and(|mode| {
         mode.eq_ignore_ascii_case("accept-new")
            || mode.eq_ignore_ascii_case("no")
            || mode.eq_ignore_ascii_case("off")
      })
   }
}

/// Commands from [`Client`] and [`ExecStream`] handles to the transport loop.
enum Cmd {
   /// Open a new command stream.
   Open(String, Sender<Result<(u32, Receiver<ExecEvent>), Error>>),
   /// Queue stdin bytes (`Some`) or request stdin EOF (`None`).
   Stdin(u32, Option<Bytes>),
   /// Tear down one session.
   Close(u32),
   /// Close the connection and stop the thread.
   Shutdown,
}

/// Active multiplexed command session inside the event loop.
struct ExecSession {
   /// Bidirectional stream for `Open`, stdin, and stdout.
   stream:      StreamId,
   /// Server-opened unidirectional stream for stderr.
   stderr:      Option<StreamId>,
   /// Pending outbound frames (`None` once send half is finished).
   stdin:       Option<VecDeque<Bytes>>,
   /// Whether stdin EOF was requested.
   stdin_eof:   bool,
   /// Whether stdout ended.
   stdout_eof:  bool,
   /// Whether stderr ended.
   stderr_eof:  bool,
   /// Exit status from the control stream.
   exit_status: Option<u32>,
   /// Cumulative stdout and stderr byte counts, plus last `Taken` total.
   counts:      (u64, u64, u64),
   /// Event sender to [`ExecStream`].
   events:      Sender<ExecEvent>,
}

impl ExecSession {
   /// Flushes queued stdin bytes and finishes the send half on EOF.
   fn flush_stdin(&mut self, connection: &mut Connection) {
      let Some(ref mut queue) = self.stdin else {
         return;
      };
      while let Some(front) = queue.front_mut() {
         match connection.send_stream(self.stream).write(front) {
            Ok(0) => break,
            Ok(written) => {
               let _ = front.split_to(written);
               if front.is_empty() {
                  queue.pop_front();
               }
            },
            Err(WriteError::Blocked) => return,
            Err(_) => {
               self.stdin = None;
               return;
            },
         }
      }
      if self.stdin_eof && queue.is_empty() {
         let _ = connection.send_stream(self.stream).finish();
         self.stdin = None;
      }
   }

   /// Pumps stdin, stdout, stderr, and `Message::Taken` confirmations.
   fn pump(&mut self, session: u32, connection: &mut Connection, outbox: &mut Outbox) {
      self.flush_stdin(connection);
      let mut drain_one = |id, eof: &mut bool, taken: &mut u64, wrap: fn(Bytes) -> ExecEvent| {
         if *eof {
            return;
         }
         *eof = drain(connection, id).map_or(true, |(chunks, finished)| {
            for chunk in chunks {
               *taken = taken.saturating_add(chunk.len() as u64);
               let _ = self.events.send(wrap(chunk));
            }
            finished
         });
      };
      drain_one(
         self.stream,
         &mut self.stdout_eof,
         &mut self.counts.0,
         ExecEvent::Stdout,
      );
      if let Some(stderr_id) = self.stderr {
         drain_one(
            stderr_id,
            &mut self.stderr_eof,
            &mut self.counts.1,
            ExecEvent::Stderr,
         );
      }
      let total = self.counts.0.saturating_add(self.counts.1);
      if total >= self.counts.2.saturating_add(CONFIRM_STEP) {
         self.counts.2 = total;
         outbox.push(&Message::Taken {
            session,
            taken: self.counts.0,
            errors: self.counts.1,
         });
      }
   }

   /// Stops and resets the session's QUIC streams.
   fn abort(&self, connection: &mut Connection) {
      let _ = connection
         .send_stream(self.stream)
         .reset(VarInt::from_u32(0));
      let _ = connection
         .recv_stream(self.stream)
         .stop(VarInt::from_u32(0));
      if let Some(id) = self.stderr {
         let _ = connection.recv_stream(id).stop(VarInt::from_u32(0));
      }
   }
}

/// Per-connection protocol state reset on each address attempt.
#[derive(Default)]
struct ConnState {
   /// Active QUIC connection handle.
   current:    Option<ConnectionHandle>,
   /// Remaining candidate addresses if handshake fails.
   spares:     usize,
   /// Start time of the in-flight handshake.
   dialed_at:  Option<Instant>,
   /// Whether the server accepted authentication.
   accepted:   bool,
   /// Control stream ID.
   control:    Option<StreamId>,
   /// Control frame reassembler.
   deframer:   Deframer,
   /// Pending outbound control frames.
   outbox:     Outbox,
   /// Host key and trusted CAs awaiting `Message::HostCertificate`.
   vouching:   Option<(PublicKey, Vec<PublicKey>)>,
   /// Signed login offers queued to send one by one.
   auth_queue: VecDeque<Request>,
   /// Unidirectional stderr streams awaiting their 4-byte session header.
   headings:   HashMap<StreamId, Vec<u8>>,
}

/// [`App`] implementation driving one persistent headless QUIC client.
struct HeadlessApp {
   /// Resolved target parameters.
   target:   ResolvedTarget,
   /// Per-connection handshake and control state.
   conn:     ConnState,
   /// Next session label.
   issued:   u32,
   /// Active command sessions.
   sessions: BTreeMap<u32, ExecSession>,
   /// Commands from [`Client`] and [`ExecStream`].
   commands: Receiver<Cmd>,
   /// Initial connect completion signal.
   ready:    Option<Sender<Result<(), Error>>>,
   /// Event loop waker.
   waker:    Arc<Waker>,
   /// Connection liveness flag.
   alive:    Arc<AtomicBool>,
   /// Smoothed RTT in nanoseconds.
   rtt_ns:   Arc<AtomicU64>,
   /// Set once shutdown is requested.
   done:     bool,
}

impl HeadlessApp {
   /// Opens the control stream if needed and returns its ID.
   fn control_stream(&mut self, connection: &mut Connection) -> Result<StreamId, Error> {
      if let Some(id) = self.conn.control {
         return Ok(id);
      }
      let id = connection
         .streams()
         .open(Dir::Bi)
         .ok_or_else(|| Error::Closed("no stream credit for control stream".to_owned()))?;
      self.conn.control = Some(id);
      Ok(id)
   }

   /// Verifies the host key (or asks for a CA host cert) after QUIC handshake.
   fn on_connected(&mut self, connection: &mut Connection) -> Result<(), Error> {
      let host_key = tls::peer_key(connection)?;
      let named = self.target.named_host();
      let (known, _) = KnownHosts::load(&self.target.config.known_files())?;
      let listed = matches!(
         known.check(named, self.target.port, &host_key),
         Trust::Known | Trust::Revoked
      );
      let trusted = known.authorities(named, self.target.port);

      if listed || trusted.is_empty() {
         return self.begin_auth(connection, Some(&host_key));
      }
      let _ = self.control_stream(connection)?;
      self.conn.outbox.push(&Message::Certify);
      self.conn.vouching = Some((host_key, trusted));
      Ok(())
   }

   /// Verifies `unverified` (when present), signs available keys, and sends
   /// the first login request.
   fn begin_auth(
      &mut self,
      connection: &mut Connection,
      unverified: Option<&PublicKey>,
   ) -> Result<(), Error> {
      if let Some(host_key) = unverified {
         KnownHosts::verify_headless(
            &self.target.config.known_files(),
            self.target.named_host(),
            self.target.port,
            host_key,
            self.target.accept_new(),
         )?;
      }
      let secret = exporter(connection)?;
      self.conn.auth_queue.clear();
      let agent = self.target.config.agent_socket();
      let _ = offer_keys(
         &KeySource {
            user:         &self.target.user,
            agent:        agent.as_deref(),
            keys:         &self.target.keys,
            certificates: &self.target.certificates,
            batch:        true,
         },
         &secret,
         |request| {
            self.conn.auth_queue.push_back(request);
            true
         },
      )?;
      if self.conn.auth_queue.is_empty() {
         return Err(Error::Auth(
            "no usable SSH key found in ssh-agent or ~/.ssh".to_owned(),
         ));
      }
      self.send_next_auth(connection)
   }

   /// Sends the next queued login request on the control stream.
   fn send_next_auth(&mut self, connection: &mut Connection) -> Result<(), Error> {
      let Some(request) = self.conn.auth_queue.pop_front() else {
         return Err(Error::Auth(
            "permission denied (server accepted none of the offered keys)".to_owned(),
         ));
      };
      let control = self.control_stream(connection)?;
      self.conn.outbox.push(&Message::Request(request));
      self.conn.outbox.flush(connection, control)
   }

   /// Processes incoming control frames.
   fn handle_control(&mut self, connection: &mut Connection, id: StreamId) -> Result<(), Error> {
      for bytes in drain(connection, id)?.0 {
         self.conn.deframer.push(&bytes);
      }
      while let Some(msg) = self.conn.deframer.pop()? {
         match msg {
            Message::Accepted => {
               self.conn.auth_queue.clear();
               self.conn.accepted = true;
               self.alive.store(true, Ordering::Release);
               if let Some(tx) = self.ready.take() {
                  let _ = tx.send(Ok(()));
               }
            },
            Message::Rejected => self.send_next_auth(connection)?,
            Message::HostCertificate(blob) => {
               let Some((host_key, trusted)) = self.conn.vouching.take() else {
                  return Err(Error::Frame);
               };
               let ok =
                  KnownHosts::verify_cert(self.target.named_host(), &host_key, &trusted, &blob);
               self.begin_auth(connection, (!ok).then_some(&host_key))?;
            },
            Message::Exit { session, status } => {
               if let Some(exec) = self.sessions.get_mut(&session) {
                  exec.exit_status = Some(status);
                  let _ = exec.events.send(ExecEvent::Exit(status));
               }
            },
            Message::Failed { session, reason } => {
               if let Some(exec) = self.sessions.remove(&session) {
                  let _ = exec.events.send(ExecEvent::Failed(reason));
                  exec.abort(connection);
               }
            },
            Message::Resumable { .. } | Message::Taken { .. } => {},
            _ => return Err(Error::Frame),
         }
      }
      Ok(())
   }

   /// Reads the 4-byte session prefix of a server-opened stderr stream.
   fn handle_heading(
      &mut self,
      connection: &mut Connection,
      stream: StreamId,
   ) -> Result<(), Error> {
      let Some(header) = self.conn.headings.get_mut(&stream) else {
         return Ok(());
      };
      let (chunks, finished) = drain(connection, stream)?;
      for chunk in chunks {
         header.extend_from_slice(&chunk);
      }
      let Some((&label, rest)) = header.split_first_chunk::<4>() else {
         if finished {
            self.conn.headings.remove(&stream);
         }
         return Ok(());
      };
      let initial = Bytes::copy_from_slice(rest);
      self.conn.headings.remove(&stream);

      let Some(exec) = self.sessions.get_mut(&u32::from_be_bytes(label)) else {
         let _ = connection.recv_stream(stream).stop(VarInt::from_u32(0));
         return Ok(());
      };
      exec.stderr = Some(stream);
      if !initial.is_empty() {
         exec.counts.1 = exec.counts.1.saturating_add(initial.len() as u64);
         let _ = exec.events.send(ExecEvent::Stderr(initial));
      }
      exec.stderr_eof = finished;
      Ok(())
   }

   /// Applies queued commands from [`Client`] and [`ExecStream`] handles.
   fn process_commands(&mut self, now: Instant, connection: &mut Connection) {
      while let Ok(cmd) = self.commands.try_recv() {
         match cmd {
            Cmd::Open(command, reply) => {
               let _ = reply.send(self.open_exec(connection, command));
            },
            Cmd::Stdin(session, Some(data)) => {
               if let Some(exec) = self.sessions.get_mut(&session)
                  && let Some(ref mut queue) = exec.stdin
               {
                  queue.push_back(data);
               }
            },
            Cmd::Stdin(session, None) => {
               if let Some(exec) = self.sessions.get_mut(&session) {
                  exec.stdin_eof = true;
               }
            },
            Cmd::Close(session) => {
               if let Some(exec) = self.sessions.remove(&session) {
                  self.conn.outbox.push(&Message::Close { session });
                  exec.abort(connection);
               }
            },
            Cmd::Shutdown => {
               for (&session, exec) in &self.sessions {
                  self.conn.outbox.push(&Message::Close { session });
                  exec.abort(connection);
               }
               self.sessions.clear();
               if let Some(control) = self.conn.control {
                  let _ = self.conn.outbox.flush(connection, control);
               }
               connection.close(now, VarInt::from_u32(0), Bytes::new());
               self.done = true;
               break;
            },
         }
      }
   }

   /// Opens a bidirectional QUIC stream and queues its `Message::Open` frame.
   fn open_exec(
      &mut self,
      connection: &mut Connection,
      command: String,
   ) -> Result<(u32, Receiver<ExecEvent>), Error> {
      let stream = connection
         .streams()
         .open(Dir::Bi)
         .ok_or_else(|| Error::Session("no QUIC stream credit available".to_owned()))?;
      self.issued = self.issued.wrapping_add(1).max(1);
      let session = self.issued;

      let frame = Message::Open(Open {
         session,
         terminal: None,
         program: Program::Command(command),
         agent: false,
         environment: self.target.environment.clone(),
         name: None,
         patience: Some(DEFAULT_SESSION_PATIENCE),
      })
      .encode();

      let (event_tx, event_rx) = channel();
      let mut exec = ExecSession {
         stream,
         stderr: None,
         stdin: Some(VecDeque::from([Bytes::from(frame)])),
         stdin_eof: false,
         stdout_eof: false,
         stderr_eof: false,
         exit_status: None,
         counts: (0, 0, 0),
         events: event_tx,
      };
      exec.flush_stdin(connection);
      self.sessions.insert(session, exec);
      Ok((session, event_rx))
   }
}

impl App for HeadlessApp {
   type Error = Error;

   fn event(
      &mut self,
      _now: Instant,
      handle: ConnectionHandle,
      connection: &mut Connection,
      event: Event,
   ) -> Result<(), Error> {
      if Some(handle) != self.conn.current {
         return Ok(());
      }
      match event {
         Event::Connected => {
            self.conn.dialed_at = None;
            self.on_connected(connection)?;
         },
         Event::Stream(StreamEvent::Readable { id }) if Some(id) == self.conn.control => {
            self.handle_control(connection, id)?;
         },
         Event::Stream(StreamEvent::Opened { dir: Dir::Uni }) => {
            while let Some(stream) = connection.streams().accept(Dir::Uni) {
               self.conn.headings.insert(stream, Vec::new());
               self.handle_heading(connection, stream)?;
            }
         },
         Event::Stream(StreamEvent::Readable { id }) if self.conn.headings.contains_key(&id) => {
            self.handle_heading(connection, id)?;
         },
         Event::Stream(StreamEvent::Readable { id }) => {
            for (&session, exec) in &mut self.sessions {
               if exec.stream == id || exec.stderr == Some(id) {
                  exec.pump(session, connection, &mut self.conn.outbox);
                  break;
               }
            }
         },
         Event::ConnectionLost { .. } if self.conn.dialed_at.is_some() && self.conn.spares > 0 => {
            self.conn.current = None;
         },
         Event::ConnectionLost {
            reason: ConnectionError::ApplicationClosed(ref close),
         } if close.error_code == PROTOCOL_ERROR => {
            return Err(Error::Closed(
               "server rejected connection (protocol mismatch)".to_owned(),
            ));
         },
         Event::ConnectionLost { reason } => return Err(Error::Closed(reason.to_string())),
         _ => {},
      }
      Ok(())
   }

   fn tick(
      &mut self,
      now: Instant,
      handle: ConnectionHandle,
      connection: &mut Connection,
   ) -> Result<Option<Instant>, Error> {
      if Some(handle) != self.conn.current {
         return Ok(None);
      }
      let rtt_nanos = u64::try_from(connection.rtt().as_nanos()).unwrap_or(u64::MAX);
      if rtt_nanos > 0 {
         self.rtt_ns.store(rtt_nanos, Ordering::Relaxed);
      }
      let deadline = self
         .conn
         .dialed_at
         .map(|at| at + self.target.connect_timeout);
      if deadline.is_some_and(|at| now >= at) {
         connection.close(now, VarInt::from_u32(0), Bytes::new());
         self.conn.current = None;
         return Ok(None);
      }

      if self.conn.accepted {
         self.process_commands(now, connection);
         if !self.done {
            let mut completed = Vec::new();
            for (&session, exec) in &mut self.sessions {
               exec.pump(session, connection, &mut self.conn.outbox);
               if exec.exit_status.is_some()
                  && exec.stdout_eof
                  && (exec.stderr.is_none() || exec.stderr_eof)
               {
                  completed.push(session);
               }
            }
            for session in completed {
               self.sessions.remove(&session);
               self.conn.outbox.push(&Message::Close { session });
            }
         }
      }
      if let Some(control) = self.conn.control {
         self.conn.outbox.flush(connection, control)?;
      }
      Ok(deadline)
   }

   fn done(&self) -> bool {
      self.done || self.conn.current.is_none()
   }

   fn waker(&self) -> Option<&Waker> {
      Some(&self.waker)
   }
}

/// Drives [`Transport`] across candidate addresses until connected or failed.
fn run_loop(
   target: ResolvedTarget,
   addresses: &[SocketAddr],
   (idle, congestion): (Duration, Congestion),
   (waker, alive, rtt_ns): (Arc<Waker>, &Arc<AtomicBool>, Arc<AtomicU64>),
   (commands, ready): (Receiver<Cmd>, Sender<Result<(), Error>>),
) {
   let (mut transport, crypto) =
      match Transport::new(congestion, idle).and_then(|tx| Ok((tx, tls::client()?))) {
         Ok(pair) => pair,
         Err(error) => {
            let _ = ready.send(Err(error));
            return;
         },
      };

   let mut app = HeadlessApp {
      target,
      conn: ConnState::default(),
      issued: 0,
      sessions: BTreeMap::new(),
      commands,
      ready: Some(ready),
      waker,
      alive: Arc::clone(alive),
      rtt_ns,
      done: false,
   };

   let mut last_error = None;
   for (index, &address) in addresses.iter().enumerate() {
      let spares = addresses.len().saturating_sub(index + 1);
      app.conn = ConnState {
         spares,
         dialed_at: Some(Instant::now()),
         ..ConnState::default()
      };
      match transport.connect(
         Instant::now(),
         address,
         SERVER_NAME,
         Arc::clone(&crypto),
         INTERACTIVE_WINDOW,
         None,
      ) {
         Ok(handle) => app.conn.current = Some(handle),
         Err(error) => {
            last_error = Some(error);
            if spares > 0 {
               continue;
            }
            break;
         },
      }
      match transport.run(&mut app) {
         Ok(()) if app.conn.accepted || app.done => break,
         Ok(()) => last_error = Some(Error::Timeout),
         Err(error) => {
            last_error = Some(error);
            break;
         },
      }
   }

   alive.store(false, Ordering::Release);
   transport.close(VarInt::from_u32(0));
   app.sessions.clear();
   if let Some(tx) = app.ready.take() {
      let _ = tx.send(Err(last_error.unwrap_or(Error::Timeout)));
   }
}
