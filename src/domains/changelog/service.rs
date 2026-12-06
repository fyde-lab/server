use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex as StdMutex};

use std::time::Duration;

use async_trait::async_trait;
use tokio::sync::{Mutex, OwnedMutexGuard, broadcast, mpsc};
use tokio::time::Instant;
use tokio_stream::{Stream, wrappers::ReceiverStream};
use uuid::Uuid;
use validator::Validate;

use crate::domains::sessions::SessionsService;
use crate::domains::users::{AddToTotalSize, RemoveFromTotalSize, UsersError, UsersService};
use crate::tools::transactor::Transactor;
use crate::tools::uuid::UuidProvider;

use super::models::MAX_ENCRYPTED_CONTENT_SIZE;
use super::{
    ChangelogEntry, ChangelogError, ConsumeSince, CountSince, DeleteUserEntries, PruneEntries,
    PrunedEntries, Result, Service, storage_postgres::ChangelogStorage,
};

/// The maximum number of not-yet-delivered entries buffered per subscriber
/// before the slowest one starts missing entries. Per user: only that
/// user's own entries count towards it (see [`LiveEntries`]).
const EVENTS_CHANNEL_CAPACITY: usize = 1024;

type Channels = HashMap<Uuid, broadcast::Sender<ChangelogEntry>>;

/// The live tail of every user's changelog: one broadcast channel per user
/// with a subscriber, so a user's entries are only ever copied to, and
/// counted against the buffers of, that user's own subscribers. A single
/// channel for everyone made each subscriber receive (and filter out) every
/// user's entries, and one busy user could make every other user's stream
/// lag and fail.
#[derive(Default)]
struct LiveEntries {
    /// Only held for a lookup and a non-blocking `send`/`subscribe`, never
    /// across an `.await`.
    channels: Arc<StdMutex<Channels>>,
}

impl LiveEntries {
    fn lock(channels: &StdMutex<Channels>) -> std::sync::MutexGuard<'_, Channels> {
        channels
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Subscribes to `user_id`'s entries recorded from now on.
    fn subscribe(&self, user_id: Uuid) -> LiveSubscription {
        let receiver = Self::lock(&self.channels)
            .entry(user_id)
            .or_insert_with(|| broadcast::channel(EVENTS_CHANNEL_CAPACITY).0)
            .subscribe();

        LiveSubscription {
            channels: self.channels.clone(),
            user_id,
            receiver: Some(receiver),
        }
    }

    /// Hands `entry` to its user's subscribers, if any.
    fn send(&self, entry: &ChangelogEntry) {
        if let Some(sender) = Self::lock(&self.channels).get(&entry.user_id) {
            // No subscriber left is not an error: the last one's `Drop`
            // removes the channel right after.
            let _ = sender.send(entry.clone());
        }
    }

    #[cfg(test)]
    fn subscriber_count(&self, user_id: Uuid) -> usize {
        Self::lock(&self.channels)
            .get(&user_id)
            .map_or(0, broadcast::Sender::receiver_count)
    }
}

/// One subscriber to a user's live entries. Dropping the last one of a
/// user removes that user's channel.
struct LiveSubscription {
    channels: Arc<StdMutex<Channels>>,
    user_id: Uuid,
    receiver: Option<broadcast::Receiver<ChangelogEntry>>,
}

impl LiveSubscription {
    async fn recv(&mut self) -> std::result::Result<ChangelogEntry, broadcast::error::RecvError> {
        match self.receiver.as_mut() {
            Some(receiver) => receiver.recv().await,
            None => Err(broadcast::error::RecvError::Closed),
        }
    }

    #[cfg(test)]
    fn try_recv(&mut self) -> std::result::Result<ChangelogEntry, broadcast::error::TryRecvError> {
        match self.receiver.as_mut() {
            Some(receiver) => receiver.try_recv(),
            None => Err(broadcast::error::TryRecvError::Closed),
        }
    }
}

impl Drop for LiveSubscription {
    fn drop(&mut self) {
        drop(self.receiver.take());
        let mut channels = LiveEntries::lock(&self.channels);
        // Checked under the lock `subscribe` takes, so no new subscriber can
        // appear in between.
        if channels
            .get(&self.user_id)
            .is_some_and(|sender| sender.receiver_count() == 0)
        {
            channels.remove(&self.user_id);
        }
    }
}

/// How many entries a `consume_since` stream holds ready ahead of its
/// consumer: once full, the next page of history isn't read until the
/// consumer catches up, so a slow one holds at most a page plus this much
/// in memory.
const STREAM_BUFFER: usize = 32;

/// How often a `consume_since` stream re-checks that its session is still
/// open. `tools::auth` only authenticates the call that opens the stream,
/// which then lasts as long as the client stays connected: without this, a
/// session revoked meanwhile (a logout, a stolen device revoked from
/// another one, a password change, an admin deleting the user) kept
/// receiving every new entry.
const SESSION_CHECK_INTERVAL: Duration = Duration::from_secs(15);

/// The page size [`DefaultService::list_since`] uses when given a `limit`
/// of `0`.
const DEFAULT_PAGE_SIZE: u32 = 100;

/// The largest page size [`DefaultService::list_since`] will honor.
const MAX_PAGE_SIZE: u32 = 1000;

/// The default [`Service`] implementation: generates each entry's id and
/// delegates persistence of the (still opaque) entry to an injected
/// [`ChangelogStorage`] (through an injected [`Transactor`]), broadcasting
/// each recorded entry to live subscribers.
pub struct DefaultService {
    storage: Arc<dyn ChangelogStorage>,
    uuid_provider: Arc<dyn UuidProvider>,
    users: Arc<dyn UsersService>,
    transactor: Arc<dyn Transactor>,
    live: LiveEntries,
    /// One lock per user, held by [`Self::record`] from before its
    /// transaction until its entry is broadcast, so a user's entries reach
    /// live subscribers in id order: a live stream drops an entry at or
    /// before the last one it sent (see [`stream_entries`]), so one
    /// broadcast out of order would be lost to it for good. Different users'
    /// calls never contend with each other.
    /// A user's entry only lives while a `record` of theirs holds or
    /// waits on its lock (see [`UserRecordLock`]), so the map holds the
    /// users recording right now, not every user who ever did. A plain
    /// `std` mutex: it's only held for a lookup, never across an `.await`,
    /// which also lets [`UserRecordLock`]'s `Drop` take it.
    record_locks: StdMutex<HashMap<Uuid, Arc<Mutex<()>>>>,
    sessions: Arc<dyn SessionsService>,
    /// [`SESSION_CHECK_INTERVAL`], overridable by tests.
    session_check_interval: Duration,
}

/// One `record`'s hold on its user's lock in [`DefaultService::record_locks`]:
/// releases it when dropped (whether the record succeeded, failed, or was
/// cancelled along with its request), and removes the user's entry if no
/// other `record` holds or waits on it.
struct UserRecordLock<'a> {
    locks: &'a StdMutex<HashMap<Uuid, Arc<Mutex<()>>>>,
    user_id: Uuid,
    guard: Option<OwnedMutexGuard<()>>,
}

impl Drop for UserRecordLock<'_> {
    fn drop(&mut self) {
        let Some(guard) = self.guard.take() else {
            return;
        };
        let lock = OwnedMutexGuard::mutex(&guard).clone();
        drop(guard);

        let mut locks = self
            .locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // The map's own handle and `lock`: nobody else holds one, and no one
        // can take a new one while the map is locked here.
        if Arc::strong_count(&lock) == 2 {
            locks.remove(&self.user_id);
        }
    }
}

impl DefaultService {
    pub fn new(
        storage: Arc<dyn ChangelogStorage>,
        uuid_provider: Arc<dyn UuidProvider>,
        users: Arc<dyn UsersService>,
        sessions: Arc<dyn SessionsService>,
        transactor: Arc<dyn Transactor>,
    ) -> Self {
        Self {
            storage,
            uuid_provider,
            users,
            transactor,
            live: LiveEntries::default(),
            record_locks: StdMutex::new(HashMap::new()),
            sessions,
            session_check_interval: SESSION_CHECK_INTERVAL,
        }
    }

    /// Overrides [`SESSION_CHECK_INTERVAL`].
    #[cfg(test)]
    fn with_session_check_interval(mut self, interval: Duration) -> Self {
        self.session_check_interval = interval;
        self
    }

    /// Takes the per-user lock [`Self::record`] holds until its entry is
    /// broadcast — see [`Self::record_locks`].
    async fn lock_user_for_record(&self, user_id: Uuid) -> UserRecordLock<'_> {
        let lock = self
            .record_locks
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entry(user_id)
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone();

        UserRecordLock {
            locks: &self.record_locks,
            user_id,
            guard: Some(lock.lock_owned().await),
        }
    }

    /// Lists up to `limit` entries with an id strictly greater than `id`,
    /// oldest first, or from the beginning of the changelog when `id`
    /// is `None`. Used internally by [`Self::consume_since`] to build its
    /// replay portion. An `id` that doesn't (yet) exist is not an error, it
    /// just yields nothing. `limit` of `0` falls back to [`DEFAULT_PAGE_SIZE`].
    async fn list_since(
        &self,
        user_id: Uuid,
        id: Option<Uuid>,
        limit: u32,
    ) -> Result<Vec<ChangelogEntry>> {
        list_page(self.storage.as_ref(), user_id, id, limit).await
    }
}

/// Lists up to `limit` of `user_id`'s entries after `id` (see
/// [`DefaultService::list_since`]): [`DEFAULT_PAGE_SIZE`] for `0`, at most
/// [`MAX_PAGE_SIZE`].
async fn list_page(
    storage: &dyn ChangelogStorage,
    user_id: Uuid,
    id: Option<Uuid>,
    limit: u32,
) -> Result<Vec<ChangelogEntry>> {
    let limit = match limit {
        0 => DEFAULT_PAGE_SIZE,
        limit => limit.min(MAX_PAGE_SIZE),
    } as i64;

    storage.list_since(user_id, id, limit).await
}

/// Re-checks, at most every `interval`, that the session a stream was
/// opened under is still open.
struct SessionCheck {
    sessions: Arc<dyn SessionsService>,
    token: String,
    interval: Duration,
    next: Instant,
}

impl SessionCheck {
    fn new(sessions: Arc<dyn SessionsService>, token: String, interval: Duration) -> Self {
        Self {
            sessions,
            token,
            interval,
            // The call opening the stream was just authenticated.
            next: Instant::now() + interval,
        }
    }

    /// When the next check is due.
    fn next(&self) -> Instant {
        self.next
    }

    /// Checks the session if a check is due: fails with
    /// [`ChangelogError::SessionRevoked`] if it's gone, or
    /// [`ChangelogError::Storage`] if it can't be looked up (the client
    /// reconnects, and `tools::auth` decides then).
    async fn check_if_due(&mut self) -> Result<()> {
        if Instant::now() < self.next {
            return Ok(());
        }
        self.next = Instant::now() + self.interval;

        match self.sessions.fetch_by_token(&self.token).await {
            Ok(Some(_)) => Ok(()),
            Ok(None) => Err(ChangelogError::SessionRevoked),
            Err(err) => Err(ChangelogError::Storage(format!(
                "failed to check a changelog stream's session: {err}"
            ))),
        }
    }
}

/// Feeds `tx` with `user_id`'s entries after `since`: `first_page`, then
/// each following page of history fetched only once the previous one has
/// been taken off the bounded channel, then every live entry `live`
/// receives for that user. Ends on the first error (after sending it), or
/// as soon as the stream's consumer is gone, or its session (`session`) is.
async fn stream_entries(
    storage: Arc<dyn ChangelogStorage>,
    user_id: Uuid,
    since: Option<Uuid>,
    first_page: Vec<ChangelogEntry>,
    mut live: LiveSubscription,
    mut session: SessionCheck,
    tx: mpsc::Sender<Result<ChangelogEntry>>,
) {
    // The id of the last entry sent (or the caller's own cursor): a live
    // entry at or before it was already replayed from history.
    let mut last = since;

    let mut page = first_page;
    while let Some(page_last) = page.last().map(|entry| entry.id) {
        for entry in page {
            if tx.send(Ok(entry)).await.is_err() {
                return;
            }
        }
        // `list_since` is exclusive, so the next page starts right after
        // `page_last`.
        last = Some(page_last);
        if let Err(err) = session.check_if_due().await {
            let _ = tx.send(Err(err)).await;
            return;
        }
        page = match list_page(storage.as_ref(), user_id, last, 0).await {
            Ok(page) => page,
            Err(err) => {
                let _ = tx.send(Err(err)).await;
                return;
            }
        };
    }

    loop {
        let received = tokio::select! {
            received = live.recv() => received,
            // Nobody to forward to anymore: don't wait for the next entry
            // to find out.
            () = tx.closed() => return,
            () = tokio::time::sleep_until(session.next()) => {
                if let Err(err) = session.check_if_due().await {
                    let _ = tx.send(Err(err)).await;
                    return;
                }
                continue;
            }
        };
        let item = match received {
            Ok(entry) if last.is_some_and(|last| entry.id <= last) => continue,
            Ok(entry) => {
                last = Some(entry.id);
                Ok(entry)
            }
            Err(broadcast::error::RecvError::Lagged(missed)) => Err(ChangelogError::Lagged(
                format!("missed {missed} live entries"),
            )),
            Err(broadcast::error::RecvError::Closed) => return,
        };
        let failed = item.is_err();
        if tx.send(item).await.is_err() || failed {
            return;
        }
    }
}

#[async_trait]
impl Service for DefaultService {
    async fn record(&self, user_id: Uuid, encrypted_content: Vec<u8>) -> Result<ChangelogEntry> {
        // Every entry costs a row whatever its size, and only its content
        // counts against the plan's size quota: an empty one would let a
        // user store unbounded rows for free. Checked before any lock or
        // storage call.
        if encrypted_content.is_empty() || encrypted_content.len() > MAX_ENCRYPTED_CONTENT_SIZE {
            return Err(ChangelogError::InvalidInput(format!(
                "encrypted_content must be 1 to {MAX_ENCRYPTED_CONTENT_SIZE} bytes, got {}",
                encrypted_content.len()
            )));
        }

        // Held until the entry is broadcast — see `record_locks`. Taken
        // before the transaction begins, and released only once it's
        // committed: the transaction holds the unit-of-work
        // lock every other transaction waits on (see `PostgresTransactor`),
        // so waiting on this lock from inside it could deadlock against a
        // holder waiting for that one.
        let guard = self.lock_user_for_record(user_id).await;

        // The entry and the user's total size are updated in one
        // transaction, so the total never drifts from the entries actually
        // recorded.
        let entry = self
            .transactor
            .transaction(async {
                let size_byte = encrypted_content.len() as u64;

                // Reserved before anything is written, so an entry that
                // would take the user's account over its plan's size limit
                // is rejected up front.
                self.users
                    .add_to_total_size(AddToTotalSize {
                        user_id,
                        delta_bytes: size_byte,
                    })
                    .await
                    .map_err(|err| match err {
                        UsersError::QuotaExceeded(message) => {
                            ChangelogError::QuotaExceeded(message)
                        }
                        err => ChangelogError::Storage(format!(
                            "failed to update user total size: {err}"
                        )),
                    })?;

                // Must be time-ordered (UUIDv7) — see `ChangelogEntry::id`.
                let entry = ChangelogEntry {
                    id: self.uuid_provider.generate(),
                    user_id,
                    size_byte,
                    encrypted_content,
                };

                self.storage.insert(&entry).await?;

                Ok::<_, ChangelogError>(entry)
            })
            .await?;

        // Only broadcast once committed, so no subscriber ever sees an
        // entry that was rolled back. No subscriber is not an error: it just
        // means nobody is watching.
        //
        // Still under the user's lock: released first, the next `record` of
        // the same user could commit and broadcast its entry before this
        // one, which a live subscriber would then drop as already sent.
        // `send` never waits, so holding the lock costs nothing.
        self.live.send(&entry);
        drop(guard);

        Ok(entry)
    }

    async fn consume_since(
        &self,
        input: ConsumeSince,
    ) -> Result<Pin<Box<dyn Stream<Item = Result<ChangelogEntry>> + Send>>> {
        let ConsumeSince {
            user_id,
            session_token,
            since: id,
        } = input;

        // Subscribed before reading history, so an entry recorded while the
        // history is being replayed is caught live rather than missed.
        let live = self.live.subscribe(user_id);

        // The first page is read here, so a storage failure up front fails
        // the call itself rather than its stream.
        let first_page = self.list_since(user_id, id, 0).await?;

        // History is streamed a page at a time, the next one only read once
        // the consumer has taken the previous one off this bounded channel:
        // the whole history used to be loaded into memory first, which for a
        // large account (and several concurrent calls) could exhaust the
        // server's.
        let (tx, rx) = mpsc::channel(STREAM_BUFFER);
        tokio::spawn(stream_entries(
            self.storage.clone(),
            user_id,
            id,
            first_page,
            live,
            SessionCheck::new(
                self.sessions.clone(),
                session_token,
                self.session_check_interval,
            ),
            tx,
        ));

        Ok(Box::pin(ReceiverStream::new(rx)))
    }

    async fn count_since(&self, input: CountSince) -> Result<u64> {
        self.storage.count_since(input.user_id, input.since).await
    }

    async fn prune(&self, input: PruneEntries) -> Result<PrunedEntries> {
        input
            .validate()
            .map_err(|errors| ChangelogError::InvalidInput(errors.to_string()))?;
        let PruneEntries { user_id, mut ids } = input;
        ids.sort_unstable();
        ids.dedup();

        // The entries and the size they took leave together, so the user's
        // and its account's totals never drift from what's stored.
        self.transactor
            .transaction(async {
                let (count, released_bytes) = self.storage.delete_entries(user_id, &ids).await?;

                if released_bytes > 0 {
                    self.users
                        .remove_from_total_size(RemoveFromTotalSize {
                            user_id,
                            delta_bytes: released_bytes,
                        })
                        .await
                        .map_err(|err| {
                            ChangelogError::Storage(format!(
                                "failed to release {released_bytes} bytes from user \
                                 {user_id}'s total size: {err}"
                            ))
                        })?;
                }

                Ok::<_, ChangelogError>(PrunedEntries {
                    count,
                    released_bytes,
                })
            })
            .await
    }

    async fn delete_all_for_user(&self, input: DeleteUserEntries) -> Result<u64> {
        self.storage.delete_all_for_user(input.user_id).await
    }

    async fn count(&self) -> Result<u64> {
        self.storage.count().await
    }
}

#[cfg(test)]
mod tests {
    use super::super::models::MAX_PRUNED_IDS;
    use super::*;
    use crate::domains::changelog::FakeChangelogEntry;
    use crate::domains::changelog::storage_postgres::MockChangelogStorage;
    use crate::domains::users::{MockUsersService, UsersError};
    use crate::tools::transactor::FakeTransactor;
    use crate::tools::uuid::MockUuidProvider;
    use mockall::predicate::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio_stream::StreamExt;

    use crate::domains::sessions::{FakeSession, MockSessionsService};

    /// A `consume_since` input for `user_id` from `since`, under a session
    /// the tests' `MockSessionsService` is never asked about (the check
    /// interval outlasts them).
    fn consume(user_id: Uuid, since: Option<Uuid>) -> ConsumeSince {
        ConsumeSince {
            user_id,
            session_token: "the-session-token".to_string(),
            since,
        }
    }

    #[tokio::test]
    async fn records_an_entry_successfully() {
        // Init
        let mut storage = MockChangelogStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut users = MockUsersService::new();

        // Variables
        let entry = FakeChangelogEntry::new().build();

        // Mocks
        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(entry.id());
        storage
            .expect_insert()
            .with(eq(entry.clone()))
            .times(1)
            .return_once(|_| Ok(()));
        users
            .expect_add_to_total_size()
            .with(eq(AddToTotalSize {
                user_id: entry.user_id(),
                delta_bytes: entry.encrypted_content().len() as u64,
            }))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        let recorded = DefaultService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(users),
            Arc::new(MockSessionsService::new()),
            Arc::new(FakeTransactor::new()),
        )
        .record(entry.user_id(), entry.encrypted_content().to_vec())
        .await
        .unwrap();

        // Asserts
        assert_eq!(recorded, entry);
    }

    #[tokio::test]
    async fn rejects_an_empty_or_oversized_entry_before_anything_else() {
        // No expectations: nothing may be counted, locked or written.
        let service = DefaultService::new(
            Arc::new(MockChangelogStorage::new()),
            Arc::new(MockUuidProvider::new()),
            Arc::new(MockUsersService::new()),
            Arc::new(MockSessionsService::new()),
            Arc::new(FakeTransactor::new()),
        );
        let user_id = Uuid::now_v7();
        let mut subscriber = service.live.subscribe(user_id);

        for content in [Vec::new(), vec![0; MAX_ENCRYPTED_CONTENT_SIZE + 1]] {
            let err = service.record(user_id, content).await.unwrap_err();
            assert!(matches!(err, ChangelogError::InvalidInput(_)), "{err:?}");
        }
        assert!(subscriber.try_recv().is_err());
    }

    /// Mocks for one successful `record` of `entry`.
    fn recording_mocks(
        entry: &ChangelogEntry,
    ) -> (MockChangelogStorage, MockUuidProvider, MockUsersService) {
        let mut storage = MockChangelogStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut users = MockUsersService::new();
        users
            .expect_add_to_total_size()
            .times(1)
            .return_once(|_| Ok(()));
        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(entry.id());
        storage.expect_insert().times(1).return_once(|_| Ok(()));
        (storage, uuid_provider, users)
    }

    fn record_lock_count(service: &DefaultService) -> usize {
        service.record_locks.lock().unwrap().len()
    }

    #[tokio::test]
    async fn forgets_a_users_lock_once_its_record_is_done() {
        let entry = FakeChangelogEntry::new().build();
        let (storage, uuid_provider, users) = recording_mocks(&entry);
        let service = DefaultService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(users),
            Arc::new(MockSessionsService::new()),
            Arc::new(FakeTransactor::new()),
        );

        service
            .record(entry.user_id(), entry.encrypted_content().to_vec())
            .await
            .unwrap();

        assert_eq!(record_lock_count(&service), 0);
    }

    #[tokio::test]
    async fn forgets_a_users_lock_once_its_record_fails() {
        let mut users = MockUsersService::new();
        users
            .expect_add_to_total_size()
            .times(1)
            .return_once(|_| Err(UsersError::QuotaExceeded("full".to_string())));
        let service = DefaultService::new(
            Arc::new(MockChangelogStorage::new()),
            Arc::new(MockUuidProvider::new()),
            Arc::new(users),
            Arc::new(MockSessionsService::new()),
            Arc::new(FakeTransactor::new()),
        );

        service
            .record(Uuid::now_v7(), b"content".to_vec())
            .await
            .unwrap_err();

        assert_eq!(record_lock_count(&service), 0);
    }

    #[tokio::test]
    async fn keeps_a_users_lock_while_another_record_waits_on_it() {
        let entry = FakeChangelogEntry::new().build();
        let (storage, uuid_provider, users) = recording_mocks(&entry);
        let service = Arc::new(DefaultService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(users),
            Arc::new(MockSessionsService::new()),
            Arc::new(FakeTransactor::new()),
        ));

        // Another `record` of the same user, still running.
        let held = service.lock_user_for_record(entry.user_id()).await;
        let waiting = tokio::spawn({
            let service = service.clone();
            let entry = entry.clone();
            async move {
                service
                    .record(entry.user_id(), entry.encrypted_content().to_vec())
                    .await
            }
        });
        // Let the spawned record reach the lock and queue on it.
        while Arc::strong_count(
            service
                .record_locks
                .lock()
                .unwrap()
                .get(&entry.user_id())
                .unwrap(),
        ) < 3
        {
            tokio::task::yield_now().await;
        }

        drop(held);
        // The waiting record still needs the entry: it isn't removed under it.
        assert_eq!(record_lock_count(&service), 1);
        waiting.await.unwrap().unwrap();
        assert_eq!(record_lock_count(&service), 0);
    }

    #[tokio::test]
    async fn rolls_back_and_broadcasts_nothing_if_the_total_size_cant_be_updated() {
        // Init
        let storage = MockChangelogStorage::new();
        let uuid_provider = MockUuidProvider::new();
        let mut users = MockUsersService::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let entry = FakeChangelogEntry::new().build();

        // Mocks
        // No `expect_insert()`: the size is reserved before anything is
        // written, so nothing is.
        users
            .expect_add_to_total_size()
            .times(1)
            .return_once(|_| Err(UsersError::Storage("boom".to_string())));

        // Run
        let service = DefaultService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(users),
            Arc::new(MockSessionsService::new()),
            transactor.clone(),
        );
        let mut subscriber = service.live.subscribe(entry.user_id());
        let err = service
            .record(entry.user_id(), entry.encrypted_content().to_vec())
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, ChangelogError::Storage(_)));
        assert_eq!((transactor.commits(), transactor.rollbacks()), (0, 1));
        assert!(subscriber.try_recv().is_err());
    }

    #[tokio::test]
    async fn rejects_an_entry_over_the_accounts_size_quota_without_writing_it() {
        // Init
        let storage = MockChangelogStorage::new();
        let mut users = MockUsersService::new();
        let transactor = Arc::new(FakeTransactor::new());

        // Variables
        let entry = FakeChangelogEntry::new().build();

        // Mocks
        // No `expect_insert()`: an entry over quota must never be written.
        users
            .expect_add_to_total_size()
            .with(eq(AddToTotalSize {
                user_id: entry.user_id(),
                delta_bytes: entry.encrypted_content().len() as u64,
            }))
            .times(1)
            .return_once(|_| Err(UsersError::QuotaExceeded("full".to_string())));

        // Run
        let service = DefaultService::new(
            Arc::new(storage),
            Arc::new(MockUuidProvider::new()),
            Arc::new(users),
            Arc::new(MockSessionsService::new()),
            transactor.clone(),
        );
        let mut subscriber = service.live.subscribe(entry.user_id());
        let err = service
            .record(entry.user_id(), entry.encrypted_content().to_vec())
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, ChangelogError::QuotaExceeded(_)));
        assert_eq!((transactor.commits(), transactor.rollbacks()), (0, 1));
        assert!(subscriber.try_recv().is_err());
    }

    #[tokio::test]
    async fn broadcasts_recorded_entries_to_subscribers() {
        // Init
        let mut storage = MockChangelogStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut users = MockUsersService::new();

        // Variables
        let entry = FakeChangelogEntry::new().build();

        // Mocks
        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(entry.id());
        storage
            .expect_insert()
            .with(eq(entry.clone()))
            .times(1)
            .return_once(|_| Ok(()));
        users
            .expect_add_to_total_size()
            .with(eq(AddToTotalSize {
                user_id: entry.user_id(),
                delta_bytes: entry.encrypted_content().len() as u64,
            }))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        let service = DefaultService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(users),
            Arc::new(MockSessionsService::new()),
            Arc::new(FakeTransactor::new()),
        );
        let mut subscriber = service.live.subscribe(entry.user_id());
        let recorded = service
            .record(entry.user_id(), entry.encrypted_content().to_vec())
            .await
            .unwrap();
        let received = subscriber.recv().await.unwrap();

        // Asserts
        assert_eq!(received, recorded);
    }

    #[tokio::test]
    async fn list_since_forwards_the_id_and_limit_to_storage() {
        // Init
        let mut storage = MockChangelogStorage::new();
        let uuid_provider = MockUuidProvider::new();

        // Variables
        let user_id = Uuid::new_v4();
        let id = Uuid::now_v7();
        let entries = vec![
            FakeChangelogEntry::new().build(),
            FakeChangelogEntry::new().build(),
        ];

        // Mocks
        let returned_entries = entries.clone();
        storage
            .expect_list_since()
            .with(eq(user_id), eq(Some(id)), eq(10i64))
            .times(1)
            .return_once(move |_, _, _| Ok(returned_entries));

        // Run
        let page = DefaultService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(MockUsersService::new()),
            Arc::new(MockSessionsService::new()),
            Arc::new(FakeTransactor::new()),
        )
        .list_since(user_id, Some(id), 10)
        .await
        .unwrap();

        // Asserts
        assert_eq!(page, entries);
    }

    #[tokio::test]
    async fn list_since_defaults_the_limit_when_zero() {
        // Init
        let mut storage = MockChangelogStorage::new();
        let uuid_provider = MockUuidProvider::new();

        // Variables
        let user_id = Uuid::new_v4();
        let id = Uuid::now_v7();

        // Mocks
        storage
            .expect_list_since()
            .with(eq(user_id), eq(Some(id)), eq(DEFAULT_PAGE_SIZE as i64))
            .times(1)
            .return_once(|_, _, _| Ok(Vec::new()));

        // Run
        DefaultService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(MockUsersService::new()),
            Arc::new(MockSessionsService::new()),
            Arc::new(FakeTransactor::new()),
        )
        .list_since(user_id, Some(id), 0)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn list_since_caps_the_limit_at_the_maximum() {
        // Init
        let mut storage = MockChangelogStorage::new();
        let uuid_provider = MockUuidProvider::new();

        // Variables
        let user_id = Uuid::new_v4();
        let id = Uuid::now_v7();

        // Mocks
        storage
            .expect_list_since()
            .with(eq(user_id), eq(Some(id)), eq(MAX_PAGE_SIZE as i64))
            .times(1)
            .return_once(|_, _, _| Ok(Vec::new()));

        // Run
        DefaultService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(MockUsersService::new()),
            Arc::new(MockSessionsService::new()),
            Arc::new(FakeTransactor::new()),
        )
        .list_since(user_id, Some(id), MAX_PAGE_SIZE + 500)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn consume_since_replays_history_across_multiple_pages_oldest_first() {
        // Init
        let mut storage = MockChangelogStorage::new();
        let uuid_provider = MockUuidProvider::new();

        // Variables
        let user_id = Uuid::new_v4();
        let first = FakeChangelogEntry::new()
            .with_id(Uuid::from_u128(1))
            .build();
        let second = FakeChangelogEntry::new()
            .with_id(Uuid::from_u128(2))
            .build();
        let third = FakeChangelogEntry::new()
            .with_id(Uuid::from_u128(3))
            .build();

        // Mocks
        let (page_one_first, page_one_second) = (first.clone(), second.clone());
        storage
            .expect_list_since()
            .with(eq(user_id), eq(None), eq(DEFAULT_PAGE_SIZE as i64))
            .times(1)
            .return_once(move |_, _, _| Ok(vec![page_one_first, page_one_second]));

        let page_two_entry = third.clone();
        storage
            .expect_list_since()
            .with(
                eq(user_id),
                eq(Some(second.id())),
                eq(DEFAULT_PAGE_SIZE as i64),
            )
            .times(1)
            .return_once(move |_, _, _| Ok(vec![page_two_entry]));

        storage
            .expect_list_since()
            .with(
                eq(user_id),
                eq(Some(third.id())),
                eq(DEFAULT_PAGE_SIZE as i64),
            )
            .times(1)
            .return_once(|_, _, _| Ok(Vec::new()));

        // Run
        let mut stream = DefaultService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(MockUsersService::new()),
            Arc::new(MockSessionsService::new()),
            Arc::new(FakeTransactor::new()),
        )
        .consume_since(consume(user_id, None))
        .await
        .unwrap();
        let replayed_first = stream.next().await.unwrap().unwrap();
        let replayed_second = stream.next().await.unwrap().unwrap();
        let replayed_third = stream.next().await.unwrap().unwrap();

        // Asserts
        assert_eq!(replayed_first, first);
        assert_eq!(replayed_second, second);
        assert_eq!(replayed_third, third);
    }

    /// Waits until `condition` holds, letting spawned tasks run meanwhile.
    async fn eventually(condition: impl Fn() -> bool) {
        for _ in 0..1000 {
            if condition() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("condition never held");
    }

    #[tokio::test]
    async fn consume_since_reads_the_next_page_only_once_the_consumer_catches_up() {
        let user_id = Uuid::now_v7();
        let pages = 3;
        // Full pages of distinct, increasing ids, then an empty one.
        let reads = Arc::new(AtomicUsize::new(0));
        let mut storage = MockChangelogStorage::new();
        storage.expect_list_since().returning({
            let reads = reads.clone();
            move |_, _, limit| {
                let page = reads.fetch_add(1, Ordering::SeqCst);
                if page >= pages {
                    return Ok(Vec::new());
                }
                Ok((0..limit as u128)
                    .map(|i| {
                        FakeChangelogEntry::new()
                            .with_id(Uuid::from_u128(1 + page as u128 * 1000 + i))
                            .build()
                    })
                    .collect())
            }
        });
        let service = service(storage);

        let mut stream = service.consume_since(consume(user_id, None)).await.unwrap();
        stream.next().await.unwrap().unwrap();
        // However long the consumer dawdles, only the first page (larger than
        // the stream's buffer) has been read.
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert_eq!(reads.load(Ordering::SeqCst), 1);

        let mut replayed = 1;
        let mut previous = Uuid::nil();
        while replayed < pages * DEFAULT_PAGE_SIZE as usize {
            let entry = stream.next().await.unwrap().unwrap();
            assert!(entry.id() > previous);
            previous = entry.id();
            replayed += 1;
        }
        eventually(|| reads.load(Ordering::SeqCst) == pages + 1).await;
    }

    #[tokio::test]
    async fn consume_since_stops_once_its_stream_is_dropped() {
        let mut storage = MockChangelogStorage::new();
        storage
            .expect_list_since()
            .times(1)
            .return_once(|_, _, _| Ok(Vec::new()));
        let service = service(storage);

        let user_id = Uuid::now_v7();
        let stream = service.consume_since(consume(user_id, None)).await.unwrap();
        eventually(|| service.live.subscriber_count(user_id) == 1).await;
        drop(stream);

        // The live tail let go of its subscription without waiting for an
        // entry to arrive, and the user's channel went with it.
        eventually(|| service.live.channels.lock().unwrap().is_empty()).await;
    }

    /// A service checking its streams' session every few milliseconds,
    /// against `sessions`.
    fn checking_service(
        storage: MockChangelogStorage,
        sessions: MockSessionsService,
    ) -> DefaultService {
        DefaultService::new(
            Arc::new(storage),
            Arc::new(MockUuidProvider::new()),
            Arc::new(MockUsersService::new()),
            Arc::new(sessions),
            Arc::new(FakeTransactor::new()),
        )
        .with_session_check_interval(Duration::from_millis(5))
    }

    #[tokio::test]
    async fn a_live_stream_ends_once_its_session_is_revoked() {
        let mut storage = MockChangelogStorage::new();
        storage
            .expect_list_since()
            .times(1)
            .return_once(|_, _, _| Ok(Vec::new()));
        let mut sessions = MockSessionsService::new();
        // Open for the first check, revoked by the second.
        let mut checks = 0;
        sessions
            .expect_fetch_by_token()
            .withf(|token| token == "the-session-token")
            .times(2)
            .returning(move |_| {
                checks += 1;
                Ok((checks == 1).then(|| FakeSession::new().build()))
            });
        let service = checking_service(storage, sessions);
        let user_id = Uuid::now_v7();

        let mut stream = service.consume_since(consume(user_id, None)).await.unwrap();

        assert!(matches!(
            stream.next().await.unwrap(),
            Err(ChangelogError::SessionRevoked)
        ));
        assert!(stream.next().await.is_none());
        eventually(|| service.live.subscriber_count(user_id) == 0).await;
    }

    #[tokio::test]
    async fn a_history_replay_ends_once_its_session_is_revoked() {
        let first = FakeChangelogEntry::new()
            .with_id(Uuid::from_u128(1))
            .build();
        let mut storage = MockChangelogStorage::new();
        let page = first.clone();
        // Only the first page: the session is checked before the next one.
        storage
            .expect_list_since()
            .times(1)
            .return_once(move |_, _, _| Ok(vec![page]));
        let mut sessions = MockSessionsService::new();
        sessions
            .expect_fetch_by_token()
            .times(1)
            .returning(|_| Ok(None));
        // Every check due at once: the one before the second page runs.
        let service =
            checking_service(storage, sessions).with_session_check_interval(Duration::ZERO);

        let mut stream = service
            .consume_since(consume(Uuid::now_v7(), None))
            .await
            .unwrap();
        assert_eq!(stream.next().await.unwrap().unwrap(), first);

        assert!(matches!(
            stream.next().await.unwrap(),
            Err(ChangelogError::SessionRevoked)
        ));
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn consume_since_fails_up_front_if_its_first_page_cant_be_read() {
        let mut storage = MockChangelogStorage::new();
        storage
            .expect_list_since()
            .times(1)
            .return_once(|_, _, _| Err(ChangelogError::Storage("boom".to_string())));

        let result = service(storage)
            .consume_since(consume(Uuid::now_v7(), None))
            .await;

        assert!(matches!(result, Err(ChangelogError::Storage(_))));
    }

    #[tokio::test]
    async fn consume_since_ends_its_stream_with_a_later_pages_error() {
        let first = FakeChangelogEntry::new()
            .with_id(Uuid::from_u128(1))
            .build();
        let mut storage = MockChangelogStorage::new();
        let page = first.clone();
        storage
            .expect_list_since()
            .with(always(), eq(None), always())
            .times(1)
            .return_once(move |_, _, _| Ok(vec![page]));
        storage
            .expect_list_since()
            .with(always(), eq(Some(first.id())), always())
            .times(1)
            .return_once(|_, _, _| Err(ChangelogError::Storage("boom".to_string())));

        let mut stream = service(storage)
            .consume_since(consume(Uuid::now_v7(), None))
            .await
            .unwrap();

        assert_eq!(stream.next().await.unwrap().unwrap(), first);
        assert!(matches!(
            stream.next().await.unwrap(),
            Err(ChangelogError::Storage(_))
        ));
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn consume_since_continues_with_live_entries_after_the_replay() {
        // Init
        let mut storage = MockChangelogStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut users = MockUsersService::new();

        // Variables
        let replayed_entry = FakeChangelogEntry::new()
            .with_id(Uuid::from_u128(1))
            .build();
        let live_entry = FakeChangelogEntry::new()
            .with_id(Uuid::from_u128(2))
            .build();
        let user_id = live_entry.user_id();

        // Mocks
        let history_entry = replayed_entry.clone();
        storage
            .expect_list_since()
            .with(eq(user_id), eq(None), eq(DEFAULT_PAGE_SIZE as i64))
            .times(1)
            .return_once(move |_, _, _| Ok(vec![history_entry]));
        storage
            .expect_list_since()
            .with(
                eq(user_id),
                eq(Some(replayed_entry.id())),
                eq(DEFAULT_PAGE_SIZE as i64),
            )
            .times(1)
            .return_once(|_, _, _| Ok(Vec::new()));
        uuid_provider
            .expect_generate()
            .times(1)
            .return_const(live_entry.id());
        storage
            .expect_insert()
            .with(eq(live_entry.clone()))
            .times(1)
            .return_once(|_| Ok(()));
        users
            .expect_add_to_total_size()
            .with(eq(AddToTotalSize {
                user_id: live_entry.user_id(),
                delta_bytes: live_entry.encrypted_content().len() as u64,
            }))
            .times(1)
            .return_once(|_| Ok(()));

        // Run
        let service = DefaultService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(users),
            Arc::new(MockSessionsService::new()),
            Arc::new(FakeTransactor::new()),
        );
        let mut stream = service.consume_since(consume(user_id, None)).await.unwrap();
        let replayed = stream.next().await.unwrap().unwrap();
        service
            .record(
                live_entry.user_id(),
                live_entry.encrypted_content().to_vec(),
            )
            .await
            .unwrap();
        let live = stream.next().await.unwrap().unwrap();

        // Asserts
        assert_eq!(replayed, replayed_entry);
        assert_eq!(live, live_entry);
    }

    #[tokio::test]
    async fn consume_since_reports_an_error_when_the_subscriber_falls_behind() {
        // Variables
        let user_id = Uuid::new_v4();

        // Init
        let mut storage = MockChangelogStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut users = MockUsersService::new();

        // Mocks
        storage
            .expect_list_since()
            .with(eq(user_id), eq(None), eq(DEFAULT_PAGE_SIZE as i64))
            .times(1)
            .return_once(|_, _, _| Ok(Vec::new()));
        storage.expect_insert().returning(|_| Ok(()));
        uuid_provider.expect_generate().returning(Uuid::now_v7);
        users.expect_add_to_total_size().returning(|_| Ok(()));

        // Run
        let service = DefaultService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(users),
            Arc::new(MockSessionsService::new()),
            Arc::new(FakeTransactor::new()),
        );
        let mut stream = service.consume_since(consume(user_id, None)).await.unwrap();

        // A consumer that stops reading its own entries: once the stream's
        // buffer is full, the live subscription fills up behind it.
        for i in 0..EVENTS_CHANNEL_CAPACITY + STREAM_BUFFER + 2 {
            service
                .record(user_id, i.to_string().into_bytes())
                .await
                .unwrap();
        }

        let result = loop {
            match stream.next().await.unwrap() {
                Ok(_) => continue,
                Err(err) => break err,
            }
        };

        // Asserts
        assert!(matches!(result, ChangelogError::Lagged(_)));
    }

    #[tokio::test]
    async fn another_users_busy_changelog_doesnt_make_a_stream_lag() {
        let (user_id, busy_user_id) = (Uuid::now_v7(), Uuid::now_v7());
        let mut storage = MockChangelogStorage::new();
        let mut uuid_provider = MockUuidProvider::new();
        let mut users = MockUsersService::new();
        storage
            .expect_list_since()
            .times(1)
            .return_once(|_, _, _| Ok(Vec::new()));
        storage.expect_insert().returning(|_| Ok(()));
        uuid_provider.expect_generate().returning(Uuid::now_v7);
        users.expect_add_to_total_size().returning(|_| Ok(()));
        let service = DefaultService::new(
            Arc::new(storage),
            Arc::new(uuid_provider),
            Arc::new(users),
            Arc::new(MockSessionsService::new()),
            Arc::new(FakeTransactor::new()),
        );
        let mut stream = service.consume_since(consume(user_id, None)).await.unwrap();

        // More than a whole channel's worth from someone else, unread.
        for i in 0..EVENTS_CHANNEL_CAPACITY + STREAM_BUFFER + 2 {
            service
                .record(busy_user_id, i.to_string().into_bytes())
                .await
                .unwrap();
        }
        let mine = service.record(user_id, b"mine".to_vec()).await.unwrap();

        assert_eq!(stream.next().await.unwrap().unwrap(), mine);
        // Nobody streams the busy user's entries: no channel kept for them.
        assert_eq!(service.live.subscriber_count(busy_user_id), 0);
        assert!(
            !service
                .live
                .channels
                .lock()
                .unwrap()
                .contains_key(&busy_user_id)
        );
    }

    fn service(storage: MockChangelogStorage) -> DefaultService {
        DefaultService::new(
            Arc::new(storage),
            Arc::new(MockUuidProvider::new()),
            Arc::new(MockUsersService::new()),
            Arc::new(MockSessionsService::new()),
            Arc::new(FakeTransactor::new()),
        )
    }

    #[tokio::test]
    async fn deletes_every_entry_of_a_user() {
        // Init
        let mut storage = MockChangelogStorage::new();
        let user_id = Uuid::now_v7();

        // Mocks
        storage
            .expect_delete_all_for_user()
            .with(eq(user_id))
            .times(1)
            .return_once(|_| Ok(4));

        // Run
        let deleted = service(storage)
            .delete_all_for_user(DeleteUserEntries { user_id })
            .await
            .unwrap();

        // Asserts
        assert_eq!(deleted, 4);
    }

    fn pruning_service(
        storage: MockChangelogStorage,
        users: MockUsersService,
        transactor: Arc<FakeTransactor>,
    ) -> DefaultService {
        DefaultService::new(
            Arc::new(storage),
            Arc::new(MockUuidProvider::new()),
            Arc::new(users),
            Arc::new(MockSessionsService::new()),
            transactor,
        )
    }

    #[tokio::test]
    async fn prune_deletes_the_entries_and_releases_their_size_in_one_transaction() {
        let mut storage = MockChangelogStorage::new();
        let mut users = MockUsersService::new();
        let transactor = Arc::new(FakeTransactor::new());
        let user_id = Uuid::now_v7();
        let (first, second) = (Uuid::now_v7(), Uuid::now_v7());

        storage
            .expect_delete_entries()
            .withf(move |user, ids| *user == user_id && ids == [first, second])
            .times(1)
            .return_once(|_, _| Ok((2, 300)));
        users
            .expect_remove_from_total_size()
            .with(eq(RemoveFromTotalSize {
                user_id,
                delta_bytes: 300,
            }))
            .times(1)
            .return_once(|_| Ok(()));

        let pruned = pruning_service(storage, users, transactor.clone())
            .prune(PruneEntries {
                user_id,
                ids: vec![second, first, second],
            })
            .await
            .unwrap();

        assert_eq!(
            pruned,
            PrunedEntries {
                count: 2,
                released_bytes: 300
            }
        );
        assert_eq!(transactor.commits(), 1);
    }

    #[tokio::test]
    async fn prune_releases_nothing_when_no_entry_was_deleted() {
        let mut storage = MockChangelogStorage::new();
        storage
            .expect_delete_entries()
            .times(1)
            .return_once(|_, _| Ok((0, 0)));
        // No `expect_remove_from_total_size()`.

        let pruned = pruning_service(
            storage,
            MockUsersService::new(),
            Arc::new(FakeTransactor::new()),
        )
        .prune(PruneEntries {
            user_id: Uuid::now_v7(),
            ids: vec![Uuid::now_v7()],
        })
        .await
        .unwrap();

        assert_eq!(pruned, PrunedEntries::default());
    }

    #[tokio::test]
    async fn prune_rolls_back_if_the_size_cant_be_released() {
        let mut storage = MockChangelogStorage::new();
        let mut users = MockUsersService::new();
        let transactor = Arc::new(FakeTransactor::new());
        storage
            .expect_delete_entries()
            .times(1)
            .return_once(|_, _| Ok((1, 10)));
        users
            .expect_remove_from_total_size()
            .times(1)
            .return_once(|_| Err(UsersError::NotFound));

        let err = pruning_service(storage, users, transactor.clone())
            .prune(PruneEntries {
                user_id: Uuid::now_v7(),
                ids: vec![Uuid::now_v7()],
            })
            .await
            .unwrap_err();

        assert!(matches!(err, ChangelogError::Storage(_)));
        assert_eq!(transactor.rollbacks(), 1);
    }

    #[tokio::test]
    async fn prune_rejects_no_ids_or_too_many_before_touching_storage() {
        for count in [0, MAX_PRUNED_IDS + 1] {
            let err = pruning_service(
                MockChangelogStorage::new(),
                MockUsersService::new(),
                Arc::new(FakeTransactor::new()),
            )
            .prune(PruneEntries {
                user_id: Uuid::now_v7(),
                ids: (0..count).map(|_| Uuid::now_v7()).collect(),
            })
            .await
            .unwrap_err();

            assert!(matches!(err, ChangelogError::InvalidInput(_)), "{count}");
        }
    }

    #[tokio::test]
    async fn counts_every_entry() {
        // Init
        let mut storage = MockChangelogStorage::new();

        // Mocks
        storage.expect_count().times(1).return_once(|| Ok(9));

        // Run
        let count = service(storage).count().await.unwrap();

        // Asserts
        assert_eq!(count, 9);
    }

    #[tokio::test]
    async fn count_since_forwards_the_user_and_cursor_to_storage() {
        // Init
        let mut storage = MockChangelogStorage::new();
        let user_id = Uuid::now_v7();
        let since = Uuid::now_v7();

        // Mocks
        storage
            .expect_count_since()
            .with(eq(user_id), eq(Some(since)))
            .times(1)
            .return_once(|_, _| Ok(142));

        // Run
        let count = service(storage)
            .count_since(CountSince {
                user_id,
                since: Some(since),
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(count, 142);
    }

    #[tokio::test]
    async fn count_since_counts_from_the_beginning_for_none() {
        // Init
        let mut storage = MockChangelogStorage::new();
        let user_id = Uuid::now_v7();

        // Mocks
        storage
            .expect_count_since()
            .with(eq(user_id), eq(None))
            .times(1)
            .return_once(|_, _| Ok(214));

        // Run
        let count = service(storage)
            .count_since(CountSince {
                user_id,
                since: None,
            })
            .await
            .unwrap();

        // Asserts
        assert_eq!(count, 214);
    }

    #[tokio::test]
    async fn count_since_passes_on_a_storage_error() {
        // Init
        let mut storage = MockChangelogStorage::new();

        // Mocks
        storage
            .expect_count_since()
            .times(1)
            .return_once(|_, _| Err(ChangelogError::Storage("boom".to_string())));

        // Run
        let result = service(storage)
            .count_since(CountSince {
                user_id: Uuid::now_v7(),
                since: None,
            })
            .await;

        // Asserts
        assert!(matches!(result, Err(ChangelogError::Storage(_))));
    }
}
