use crate::{http, network, profiles, system::wide};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::Ipv4Addr;
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use url::Url;
use windows_sys::Win32::Networking::WinHttp::{
    WINHTTP_QUERY_CONTENT_LENGTH, WINHTTP_QUERY_CONTENT_RANGE, WINHTTP_QUERY_ETAG,
    WINHTTP_QUERY_RETRY_AFTER,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_REPARSE_POINT, GetVolumeInformationByHandleW, MOVEFILE_WRITE_THROUGH,
    MoveFileExW,
};
use windows_sys::Win32::System::SystemServices::FILE_NAMED_STREAMS;

const MIB: u64 = 1024 * 1024;
const CHECK_BYTES: usize = 64 * 1024;
const IDENTITY: &str = "Accept-Encoding: identity\r\n";
const WORKERS: usize = 4;
const MANUAL: u8 = 1;
const GAME: u8 = 2;
const CANCEL: u8 = 4;
static SINGLE_SEQUENCE: AtomicUsize = AtomicUsize::new(0);

#[derive(Default)]
pub(crate) struct Control {
    flags: Mutex<u8>,
    wake: Condvar,
    total: AtomicU64,
    complete: AtomicU64,
    limit_bps: AtomicU64,
    game_limit_bps: AtomicU64,
    pace_state: Mutex<Option<(Instant, f64)>>,
}

impl Control {
    pub fn manual(&self, pause: bool) {
        self.set(MANUAL, pause);
    }
    pub fn game(&self, pause: bool) {
        self.set(GAME, pause);
    }
    pub fn cancel(&self) {
        self.set(CANCEL, true);
    }

    pub fn set_limit_bps(&self, bps: u64) {
        self.limit_bps.store(bps, Ordering::Relaxed);
        self.wake.notify_all();
    }

    pub fn set_game_limit_bps(&self, bps: u64) {
        self.game_limit_bps.store(bps, Ordering::Relaxed);
        self.wake.notify_all();
    }

    pub fn effective_limit_bps(&self) -> u64 {
        let manual = self.limit_bps.load(Ordering::Relaxed);
        let flags = *self.flags.lock().unwrap();
        let game_active = flags & GAME != 0;
        let game = if game_active {
            self.game_limit_bps.load(Ordering::Relaxed)
        } else {
            0
        };
        match (manual, game) {
            (0, g) => g,
            (m, 0) => m,
            (m, g) => m.min(g),
        }
    }

    fn set(&self, bit: u8, enabled: bool) {
        let mut flags = self.flags.lock().unwrap();
        *flags = if enabled { *flags | bit } else { *flags & !bit };
        self.wake.notify_all();
    }

    fn is_paused_blocking(&self, state: u8) -> bool {
        if state & CANCEL != 0 {
            return false;
        }
        if state & MANUAL != 0 {
            return true;
        }
        if state & GAME != 0 && self.game_limit_bps.load(Ordering::Relaxed) == 0 {
            return true;
        }
        false
    }

    pub fn snapshot(&self) -> (u64, u64, bool, bool) {
        let flags = *self.flags.lock().unwrap();
        (
            self.complete.load(Ordering::Relaxed),
            self.total.load(Ordering::Relaxed),
            flags & MANUAL != 0,
            flags & GAME != 0,
        )
    }

    pub fn checkpoint(&self) -> io::Result<()> {
        let flags = self
            .wake
            .wait_while(self.flags.lock().unwrap(), |state| {
                self.is_paused_blocking(*state)
            })
            .unwrap();
        if *flags & CANCEL != 0 {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "Загрузка остановлена.",
            ));
        }
        Ok(())
    }

    fn pace(&self, bytes: u64) -> io::Result<()> {
        self.checkpoint()?;
        let limit = self.effective_limit_bps();
        if limit == 0 || bytes == 0 {
            return Ok(());
        }
        let wait = {
            let mut state = self.pace_state.lock().unwrap();
            let now = Instant::now();
            let (last, mut tokens) = state.unwrap_or((now, limit as f64));
            let elapsed = now.saturating_duration_since(last).as_secs_f64();
            tokens =
                (tokens + elapsed * limit as f64).min((limit as f64).max(CHECK_BYTES as f64 * 2.0));
            tokens -= bytes as f64;
            *state = Some((now, tokens));
            if tokens < 0.0 {
                Some(Duration::from_secs_f64((-tokens / limit as f64).min(1.0)))
            } else {
                None
            }
        };
        if let Some(duration) = wait {
            self.delay(duration)?;
        }
        Ok(())
    }

    fn delay(&self, duration: Duration) -> io::Result<()> {
        let finish = Instant::now() + duration;
        let mut flags = self.flags.lock().unwrap();
        while *flags & CANCEL == 0 {
            let remaining = finish.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            (flags, _) = self.wake.wait_timeout(flags, remaining).unwrap();
        }
        drop(flags);
        self.checkpoint()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct ChannelTarget {
    pub luid: u64,
    pub name: String,
    pub index: Option<u32>,
    pub bind_ip: Option<Ipv4Addr>,
    pub quota_remaining: Option<u64>,
}

#[derive(Clone, Debug, Default)]
pub(crate) enum RouteOptions {
    #[default]
    SystemDefault,
    SingleAdapter(ChannelTarget),
    MultiWan(Vec<ChannelTarget>),
}

#[derive(Debug)]
pub(crate) struct Report {
    pub path: PathBuf,
    pub bytes: u64,
    pub elapsed: Duration,
    pub resumed: u64,
    pub segmented: bool,
    pub sha256: String,
    pub per_channel_bytes: Vec<(u64, String, u64)>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Range {
    start: u64,
    end: u64,
    total: u64,
}

fn parse_range(value: &str) -> Option<Range> {
    let (bounds, total) = value.strip_prefix("bytes ")?.split_once('/')?;
    let (start, end) = bounds.split_once('-')?;
    let result = Range {
        start: start.parse().ok()?,
        end: end.parse().ok()?,
        total: total.parse().ok()?,
    };
    (result.start <= result.end && result.end < result.total).then_some(result)
}

fn strong_etag(value: &str) -> bool {
    value.len() >= 2
        && value.starts_with('"')
        && value.ends_with('"')
        && value[1..value.len() - 1]
            .bytes()
            .all(|byte| (0x21..=0x7e).contains(&byte) && byte != b'"')
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema: u8,
    resource: String,
    etag: String,
    total: u64,
    chunk: u64,
    verified: Vec<Option<String>>,
}

struct Staging {
    data: PathBuf,
    journal: PathBuf,
}

impl Staging {
    fn for_target(target: &Path) -> io::Result<Self> {
        let normal = target
            .parent()
            .ok_or_else(|| io::Error::other("Выберите каталог для файла."))?;
        let leaf = target
            .file_name()
            .ok_or_else(|| io::Error::other("Выберите имя файла."))?;
        let canonical = normal.canonicalize()?;
        let name = format!(
            ".takt-{:x}",
            Sha256::digest(canonical.join(leaf).to_string_lossy().as_bytes())
        );
        Ok(Self {
            data: normal.join(format!("{name}.part")),
            journal: normal.join(format!("{name}.json")),
        })
    }
}

fn digest(reader: &mut impl Read, control: &Control) -> io::Result<(u64, String)> {
    let mut total = 0;
    let mut hash = Sha256::new();
    let mut block = [0; CHECK_BYTES];
    loop {
        control.checkpoint()?;
        let len = reader.read(&mut block)?;
        if len == 0 {
            break;
        }
        hash.update(&block[..len]);
        total += len as u64;
    }
    Ok((total, format!("{:x}", hash.finalize())))
}

fn checked_final(
    stage: &Path,
    destination: &Path,
    expected: Option<&str>,
    control: &Control,
    remote: bool,
) -> io::Result<(u64, String)> {
    let mut file = File::open(stage)?;
    let (written, checksum) = digest(&mut file, control)?;
    if expected.is_some_and(|expected| !expected.eq_ignore_ascii_case(&checksum)) {
        return Err(io::Error::other(
            "SHA-256 не совпал. Файл не помещён в выбранное расположение.",
        ));
    }
    control.checkpoint()?;
    if remote {
        mark_internet(&file, stage)?;
    }
    drop(file);
    if unsafe {
        MoveFileExW(
            wide(stage).as_ptr(),
            wide(destination).as_ptr(),
            MOVEFILE_WRITE_THROUGH,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok((written, checksum))
}

fn mark_internet(file: &File, path: &Path) -> io::Result<()> {
    let mut flags = 0;
    let volume = unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut flags,
            null_mut(),
            0,
        )
    };
    if volume == 0 {
        return Err(io::Error::last_os_error());
    }
    if flags & FILE_NAMED_STREAMS != 0 {
        let mut zone = path.as_os_str().to_os_string();
        zone.push(":Zone.Identifier");
        fs::write(Path::new(&zone), b"[ZoneTransfer]\r\nZoneId=3\r\n")?;
    }
    Ok(())
}

fn save_manifest(path: &Path, manifest: &Manifest) -> io::Result<()> {
    profiles::write_atomic(
        path,
        &serde_json::to_vec(manifest).map_err(io::Error::other)?,
    )
}

fn staging_file(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(info)
            if info.is_file() && info.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 =>
        {
            Ok(Some(info))
        }
        Ok(_) => Err(io::Error::other(
            "Служебный путь загрузки занят. Выберите другое имя.",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn prepare(
    stage: &Staging,
    resource: &str,
    range: Range,
    etag: String,
    control: &Control,
) -> io::Result<(Manifest, u64)> {
    let chunk = range
        .total
        .div_ceil(32)
        .clamp(MIB, 16 * MIB)
        .max(range.total.div_ceil(4096));
    let count = range.total.div_ceil(chunk) as usize;
    let mut manifest = Manifest {
        schema: 1,
        resource: format!("{:x}", Sha256::digest(resource.as_bytes())),
        etag,
        total: range.total,
        chunk,
        verified: vec![None; count],
    };
    let data_info = staging_file(&stage.data)?;
    let existing = if let Some(info) = staging_file(&stage.journal)? {
        let invalid = || io::Error::other("Журнал частей повреждён. Выберите новое имя файла.");
        const LIMIT: u64 = MIB;
        if info.len() > LIMIT {
            return Err(invalid());
        }
        let mut data = Vec::new();
        File::open(&stage.journal)?
            .take(LIMIT + 1)
            .read_to_end(&mut data)?;
        if data.len() as u64 > LIMIT {
            return Err(invalid());
        }
        Some(serde_json::from_slice::<Manifest>(&data).map_err(|_| invalid())?)
    } else {
        None
    };
    if data_info.is_some() && existing.is_none() {
        return Err(io::Error::other(
            "Файл частей остался без журнала. Выберите другое имя.",
        ));
    }
    let same = existing.as_ref().is_some_and(|old| {
        old.schema == 1
            && old.resource == manifest.resource
            && old.etag == manifest.etag
            && old.chunk == chunk
            && old.total == range.total
            && old.verified.len() == count
    });
    let mut reusing = 0;
    if same
        && data_info
            .as_ref()
            .is_some_and(|info| info.len() == range.total)
    {
        let mut file = File::open(&stage.data)?;
        for (index, saved) in existing.as_ref().unwrap().verified.iter().enumerate() {
            if let Some(hash) = saved {
                let (start, len) = span(index, chunk, range.total);
                file.seek(SeekFrom::Start(start))?;
                let (read, actual) = digest(&mut (&mut file).take(len), control)?;
                if read == len && &actual == hash {
                    manifest.verified[index] = Some(actual);
                    reusing += len;
                }
            }
        }
    }
    let fresh = data_info.is_none();
    let data = OpenOptions::new()
        .write(true)
        .create_new(fresh)
        .open(&stage.data)?;
    let result = data
        .set_len(range.total)
        .and_then(|()| save_manifest(&stage.journal, &manifest));
    if result.is_err() && fresh {
        drop(data);
        let _ = fs::remove_file(&stage.data);
    }
    result?;
    Ok((manifest, reusing))
}

fn span(index: usize, chunk: u64, total: u64) -> (u64, u64) {
    let start = index as u64 * chunk;
    (start, chunk.min(total - start))
}

struct ActiveChannel {
    luid: u64,
    name: String,
    proxy: Option<network::BoundProxy>,
    proxy_addr: Option<String>,
    quota_remaining: Option<u64>,
    used: AtomicU64,
    healthy: AtomicBool,
}

impl ActiveChannel {
    fn open(target: &ChannelTarget) -> io::Result<Self> {
        let proxy = if target.index.is_some() || target.bind_ip.is_some() {
            Some(network::BoundProxy::start(target.bind_ip, target.index)?)
        } else {
            None
        };
        let proxy_addr = proxy.as_ref().map(network::BoundProxy::proxy_authority);
        Ok(Self {
            luid: target.luid,
            name: target.name.clone(),
            proxy,
            proxy_addr,
            quota_remaining: target.quota_remaining,
            used: AtomicU64::new(0),
            healthy: AtomicBool::new(true),
        })
    }

    fn can_accept(&self, bytes: u64) -> bool {
        if !self.healthy.load(Ordering::Relaxed) {
            return false;
        }
        self.quota_remaining
            .is_none_or(|cap| self.used.load(Ordering::Relaxed).saturating_add(bytes) <= cap)
    }

    fn record(&self, bytes: u64) {
        self.used.fetch_add(bytes, Ordering::Relaxed);
    }
}

enum JobError {
    Restart,
    Request(io::Error),
}

impl From<io::Error> for JobError {
    fn from(error: io::Error) -> Self {
        Self::Request(error)
    }
}

struct SegmentJob<'a> {
    url: &'a Url,
    etag: String,
    chunk: u64,
    total: u64,
    stage: &'a Staging,
    manifest: Mutex<Manifest>,
    queue: Mutex<Vec<usize>>,
    concurrency: AtomicUsize,
    stopped: AtomicBool,
    control: &'a Control,
    channels: &'a [Arc<ActiveChannel>],
}

impl SegmentJob<'_> {
    fn pick_channel(&self, preferred: usize, needed: u64) -> Option<usize> {
        if self.channels.is_empty() {
            return None;
        }
        let len = self.channels.len();
        for offset in 0..len {
            let idx = (preferred + offset) % len;
            if self.channels[idx].can_accept(needed) {
                return Some(idx);
            }
        }
        None
    }

    fn worker(&self, number: usize) -> Result<(), JobError> {
        let mut file = OpenOptions::new().write(true).open(&self.stage.data)?;
        let multi = self.channels.len() > 1;
        let mut channel_idx = if self.channels.is_empty() {
            0
        } else {
            number % self.channels.len()
        };
        let mut client = {
            let proxy_addr = self
                .channels
                .get(channel_idx)
                .and_then(|c| c.proxy_addr.as_deref());
            http::Client::new_with_proxy(self.url, proxy_addr)?
        };
        let mut healthy_streak = 0usize;

        while number < self.concurrency.load(Ordering::Relaxed)
            && !self.stopped.load(Ordering::Relaxed)
        {
            self.control.checkpoint()?;
            let index = {
                let mut q = self.queue.lock().unwrap();
                q.pop()
            };
            let Some(index) = index else {
                break;
            };
            if self.manifest.lock().unwrap().verified[index].is_some() {
                continue;
            }
            let (start, length) = span(index, self.chunk, self.total);
            if !self.channels.is_empty() {
                let Some(chosen) = self.pick_channel(channel_idx, length) else {
                    self.queue.lock().unwrap().push(index);
                    return Err(io::Error::other(
                        "Все выбранные каналы недоступны или исчерпали квоту.",
                    )
                    .into());
                };
                if chosen != channel_idx {
                    channel_idx = chosen;
                    client = http::Client::new_with_proxy(
                        self.url,
                        self.channels[channel_idx].proxy_addr.as_deref(),
                    )?;
                }
            }

            let end = start + length - 1;
            let headers = format!(
                "{IDENTITY}Range: bytes={start}-{end}\r\nIf-Range: {}\r\n",
                self.etag
            );
            let mut response = match client.get(self.url, &headers) {
                Ok(resp) => resp,
                Err(err) if multi => {
                    self.channels[channel_idx]
                        .healthy
                        .store(false, Ordering::Relaxed);
                    self.queue.lock().unwrap().push(index);
                    if let Some(next_ch) = self.pick_channel(channel_idx + 1, length) {
                        channel_idx = next_ch;
                        client = http::Client::new_with_proxy(
                            self.url,
                            self.channels[channel_idx].proxy_addr.as_deref(),
                        )?;
                        continue;
                    }
                    return Err(err.into());
                }
                Err(err) => return Err(err.into()),
            };

            for attempt in 0..2 {
                if !matches!(response.status, 429 | 503) {
                    break;
                }
                healthy_streak = 0;
                self.concurrency.store(1, Ordering::Relaxed);
                let hint = response.header(WINHTTP_QUERY_RETRY_AFTER)?;
                let seconds = match hint {
                    Some(value) => value.parse::<u64>().ok().filter(|delay| *delay <= 30),
                    None => Some(1 << attempt),
                };
                let Some(seconds) = seconds else {
                    break;
                };
                drop(response);
                self.control.delay(Duration::from_secs(seconds))?;
                response = client.get(self.url, &headers)?;
            }
            if matches!(response.status, 200 | 416)
                || (response.status == 206 && response.url != *self.url)
            {
                return Err(JobError::Restart);
            }
            if response.status != 206 {
                return Err(io::Error::other(format!(
                    "Сегмент вернул HTTP {}. Части сохранены.",
                    response.status
                ))
                .into());
            }
            let actual = response
                .header(WINHTTP_QUERY_CONTENT_RANGE)?
                .as_deref()
                .and_then(parse_range);
            if actual
                != Some(Range {
                    start,
                    end,
                    total: self.total,
                })
                || response
                    .header(WINHTTP_QUERY_ETAG)?
                    .is_some_and(|value| value != self.etag)
            {
                return Err(JobError::Restart);
            }
            file.seek(SeekFrom::Start(start))?;
            let mut remaining = length;
            let mut digest = Sha256::new();
            let mut block = [0u8; CHECK_BYTES];
            while remaining > 0 {
                self.control.checkpoint()?;
                if self.stopped.load(Ordering::Relaxed) {
                    return Ok(());
                }
                let max = remaining.min(CHECK_BYTES as u64) as usize;
                let n = response.read(&mut block[..max])?;
                if n == 0 {
                    return Err(io::Error::other(
                        "Сервер прервал сегмент. Готовые части сохранены.",
                    )
                    .into());
                }
                self.control.pace(n as u64)?;
                digest.update(&block[..n]);
                file.write_all(&block[..n])?;
                remaining -= n as u64;
                if let Some(ch) = self.channels.get(channel_idx) {
                    ch.record(n as u64);
                }
            }
            if response.read(&mut block[..1])? != 0 {
                return Err(JobError::Restart);
            }
            file.sync_data()?;
            let mut manifest = self.manifest.lock().unwrap();
            manifest.verified[index] = Some(format!("{:x}", digest.finalize()));
            save_manifest(&self.stage.journal, &manifest)?;
            self.control.complete.fetch_add(length, Ordering::Relaxed);
            healthy_streak += 1;
            if healthy_streak >= 2 {
                let cur = self.concurrency.load(Ordering::Relaxed);
                if cur < WORKERS {
                    let _ = self.concurrency.compare_exchange(
                        cur,
                        cur + 1,
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                    );
                }
            }
        }
        Ok(())
    }
}

fn single(
    mut response: http::Response,
    target: &Path,
    expected: Option<&str>,
    control: &Control,
    started: Instant,
    channel: Option<&ActiveChannel>,
) -> io::Result<Report> {
    if response.status != 200 {
        return Err(io::Error::other(format!(
            "Сервер вернул HTTP {}.",
            response.status
        )));
    }
    let length = response
        .header(WINHTTP_QUERY_CONTENT_LENGTH)?
        .and_then(|value| value.parse::<u64>().ok());
    control.total.store(length.unwrap_or(0), Ordering::Relaxed);
    control.complete.store(0, Ordering::Relaxed);
    let sequence = SINGLE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let staging = Staging::for_target(target)?
        .data
        .with_extension(format!("{}-{sequence}.single", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staging)?;
    let result = (|| {
        let mut block = [0u8; CHECK_BYTES];
        loop {
            control.checkpoint()?;
            let n = response.read(&mut block)?;
            if n == 0 {
                break;
            }
            control.pace(n as u64)?;
            file.write_all(&block[..n])?;
            control.complete.fetch_add(n as u64, Ordering::Relaxed);
            if let Some(ch) = channel {
                ch.record(n as u64);
            }
        }
        if length.is_some_and(|total| total != control.complete.load(Ordering::Relaxed)) {
            return Err(io::Error::other("Размер ответа не совпал с заголовком."));
        }
        file.sync_all()
    })();
    drop(file);
    let result = result.and_then(|()| {
        checked_final(
            &staging,
            target,
            expected,
            control,
            response.url.scheme() == "https",
        )
    });
    if result.is_err() {
        let _ = fs::remove_file(&staging);
    }
    let (bytes, sha256) = result?;
    let per_channel_bytes = channel
        .map(|c| vec![(c.luid, c.name.clone(), bytes)])
        .unwrap_or_default();
    Ok(Report {
        path: target.to_owned(),
        bytes,
        elapsed: started.elapsed(),
        resumed: 0,
        segmented: false,
        sha256,
        per_channel_bytes,
    })
}

pub(crate) fn download(
    url: &Url,
    target: &Path,
    expected: Option<&str>,
    control: &Control,
) -> io::Result<Report> {
    download_with_route(url, target, expected, control, &RouteOptions::SystemDefault)
}

pub(crate) fn download_with_route(
    url: &Url,
    target: &Path,
    expected: Option<&str>,
    control: &Control,
    route: &RouteOptions,
) -> io::Result<Report> {
    if expected.is_some_and(|sha| sha.len() != 64 || !sha.bytes().all(|c| c.is_ascii_hexdigit())) {
        return Err(io::Error::other(
            "SHA-256 должен содержать 64 шестнадцатеричных символа.",
        ));
    }
    if target.exists() {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "Итоговый файл уже существует. Выберите другое имя.",
        ));
    }
    let channels: Vec<Arc<ActiveChannel>> = match route {
        RouteOptions::SystemDefault => Vec::new(),
        RouteOptions::SingleAdapter(ch) => vec![Arc::new(ActiveChannel::open(ch)?)],
        RouteOptions::MultiWan(list) => list
            .iter()
            .filter_map(|ch| ActiveChannel::open(ch).ok().map(Arc::new))
            .collect(),
    };
    let started = Instant::now();
    let mut active_probe_idx = channels.iter().position(|c| c.can_accept(1)).unwrap_or(0);
    control.checkpoint()?;
    let (client, probe) = loop {
        let proxy = channels
            .get(active_probe_idx)
            .and_then(|c| c.proxy_addr.as_deref());
        let client = http::Client::new_with_proxy(url, proxy)?;
        match client.get(url, &format!("{IDENTITY}Range: bytes=0-0\r\n")) {
            Ok(resp) => break (client, resp),
            Err(err) if channels.len() > 1 => {
                channels[active_probe_idx]
                    .healthy
                    .store(false, Ordering::Relaxed);
                if let Some(next) = channels.iter().position(|c| c.can_accept(1)) {
                    active_probe_idx = next;
                    continue;
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        }
    };
    if probe.status == 200 {
        return single(
            probe,
            target,
            expected,
            control,
            started,
            channels.get(active_probe_idx).map(Arc::as_ref),
        );
    }
    let range = probe
        .header(WINHTTP_QUERY_CONTENT_RANGE)?
        .as_deref()
        .and_then(parse_range)
        .filter(|range| range.start == 0 && range.end == 0 && range.total >= 2 * MIB);
    let etag = probe
        .header(WINHTTP_QUERY_ETAG)?
        .filter(|etag| strong_etag(etag));
    if !matches!(probe.status, 206 | 416) {
        return Err(io::Error::other(format!(
            "Сервер вернул HTTP {}.",
            probe.status
        )));
    }
    let final_url = probe.url.clone();
    let segmented = probe.status == 206 && range.is_some() && etag.is_some();
    drop(probe);
    if !segmented {
        control.checkpoint()?;
        return single(
            client.get(&final_url, IDENTITY)?,
            target,
            expected,
            control,
            started,
            channels.first().map(Arc::as_ref),
        );
    }
    let range = range.unwrap();
    let etag = etag.unwrap();
    let staging = Staging::for_target(target)?;
    let checksum_identity = expected.map(|sha| format!("{url}\n{}", sha.to_ascii_lowercase()));
    let resource = checksum_identity.as_deref().unwrap_or(final_url.as_str());
    let (manifest, resumed) = prepare(&staging, resource, range, etag.clone(), control)?;
    control.total.store(range.total, Ordering::Relaxed);
    control.complete.store(resumed, Ordering::Relaxed);
    let count = manifest.verified.len();
    let queue: Vec<usize> = (0..count).rev().collect();
    let initial_workers = if channels.len() > 1 {
        WORKERS.min(count.max(1))
    } else {
        2.min(count.max(1))
    };
    let job = SegmentJob {
        url: &final_url,
        etag,
        chunk: manifest.chunk,
        total: range.total,
        stage: &staging,
        manifest: Mutex::new(manifest),
        queue: Mutex::new(queue),
        concurrency: AtomicUsize::new(initial_workers),
        stopped: AtomicBool::new(false),
        control,
        channels: &channels,
    };
    let outcomes = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..WORKERS)
            .map(|number| {
                let job = &job;
                scope.spawn(move || {
                    let result = job.worker(number);
                    if result.is_err() {
                        job.stopped.store(true, Ordering::Relaxed);
                    }
                    result
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect::<Vec<_>>()
    });
    if outcomes
        .iter()
        .any(|result| matches!(result, Err(JobError::Restart)))
    {
        control.checkpoint()?;
        let result = single(
            client.get(&final_url, IDENTITY)?,
            target,
            expected,
            control,
            started,
            channels.first().map(Arc::as_ref),
        );
        if result.is_ok() {
            let _ = fs::remove_file(&staging.data);
            let _ = fs::remove_file(&staging.journal);
        }
        return result;
    }
    for result in outcomes {
        if let Err(JobError::Request(error)) = result {
            return Err(error);
        }
    }
    if control.complete.load(Ordering::Relaxed) != range.total {
        return Err(io::Error::other(
            "Часть диапазонов не завершена. Загрузку можно продолжить.",
        ));
    }
    let (bytes, sha256) = checked_final(
        &staging.data,
        target,
        expected,
        control,
        final_url.scheme() == "https",
    )?;
    let _ = fs::remove_file(&staging.journal);
    let per_channel_bytes = channels
        .iter()
        .map(|c| {
            let transferred = c.proxy.as_ref().map_or(
                c.used.load(Ordering::Relaxed),
                network::BoundProxy::bytes_transferred,
            );
            (c.luid, c.name.clone(), transferred)
        })
        .collect();
    Ok(Report {
        path: target.to_owned(),
        bytes,
        elapsed: started.elapsed(),
        resumed,
        segmented: true,
        sha256,
        per_channel_bytes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread::{self, JoinHandle};
    use std::time::SystemTime;

    fn serve(data: Arc<Vec<u8>>, ranges: bool, count: usize) -> (Url, JoinHandle<Vec<String>>) {
        serve_etag(data, ranges, count, "\"fixture\"")
    }

    fn serve_etag(
        data: Arc<Vec<u8>>,
        ranges: bool,
        count: usize,
        etag: &'static str,
    ) -> (Url, JoinHandle<Vec<String>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = Url::parse(&format!(
            "http://{}/fixture.bin",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        listener.set_nonblocking(true).unwrap();
        let task = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(12);
            let mut requests = Vec::new();
            while requests.len() != count && Instant::now() < deadline {
                let mut socket = match listener.accept() {
                    Ok((socket, _)) => socket,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(error) => panic!("{error}"),
                };
                socket.set_nonblocking(false).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                socket
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut reader = BufReader::new(&socket);
                let mut range = String::new();
                let mut if_range = String::new();
                loop {
                    let mut header = String::new();
                    if reader.read_line(&mut header).unwrap() == 0 || header == "\r\n" {
                        break;
                    }
                    let lower = header.to_ascii_lowercase();
                    if let Some(value) = lower.strip_prefix("range: bytes=") {
                        range = value.trim().to_owned();
                    }
                    if let Some(value) = header
                        .get(..9)
                        .filter(|p| p.eq_ignore_ascii_case("if-range:"))
                    {
                        let _ = value;
                        if_range = header[9..].trim().to_owned();
                    }
                }
                drop(reader);
                let mismatched = !if_range.is_empty() && if_range != etag;
                let (body, status, headers) = if ranges && !mismatched {
                    let (first, last) = range.split_once('-').unwrap();
                    let first: usize = first.parse().unwrap();
                    let last: usize = last.parse().unwrap();
                    (
                        &data[first..=last],
                        "206 Partial Content",
                        format!(
                            "Content-Range: bytes {first}-{last}/{}\r\nETag: {etag}\r\n",
                            data.len()
                        ),
                    )
                } else {
                    (data.as_slice(), "200 OK", format!("ETag: {etag}\r\n"))
                };
                write!(
                    socket,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{headers}Connection: close\r\n\r\n",
                    body.len()
                )
                .unwrap();
                let _ = socket.write_all(body);
                requests.push(range);
            }
            assert_eq!(requests.len(), count);
            requests
        });
        (url, task)
    }

    fn workspace() -> PathBuf {
        let time = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("takt-transfer-{}-{time}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn resumes_only_verified_ranges_and_publishes_the_complete_file() {
        let data = Arc::new(
            (0..3 * MIB)
                .map(|index| (index % 233) as u8)
                .collect::<Vec<_>>(),
        );
        let (url, server) = serve(data.clone(), true, 3);
        let dir = workspace();
        let target = dir.join("download.bin");
        let stage = Staging::for_target(&target).unwrap();
        let control = Control::default();
        let sha = format!("{:x}", Sha256::digest(data.as_slice()));
        let (mut journal, _) = prepare(
            &stage,
            &format!("{url}\n{sha}"),
            Range {
                start: 0,
                end: 0,
                total: data.len() as u64,
            },
            "\"fixture\"".into(),
            &control,
        )
        .unwrap();
        let first = &data[..MIB as usize];
        OpenOptions::new()
            .write(true)
            .open(&stage.data)
            .unwrap()
            .write_all(first)
            .unwrap();
        journal.verified[0] = Some(format!("{:x}", Sha256::digest(first)));
        journal.verified[1] = Some(String::from("invalid"));
        save_manifest(&stage.journal, &journal).unwrap();

        let report = download(&url, &target, Some(&sha), &control).unwrap();
        assert!(report.segmented);
        assert_eq!(report.resumed, MIB);
        assert_eq!(report.bytes, data.len() as u64);
        assert_eq!(report.sha256, sha);
        assert_eq!(fs::read(&target).unwrap(), *data);
        let mut requests = server.join().unwrap();
        requests.sort();
        assert_eq!(requests, ["0-0", "1048576-2097151", "2097152-3145727"]);
        assert!(!stage.data.exists() && !stage.journal.exists());
        fs::remove_file(&target).unwrap();
        fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn never_merges_chunks_when_server_object_changes_between_runs() {
        let old_data = Arc::new(vec![0x11u8; (3 * MIB) as usize]);
        let new_data = Arc::new(vec![0x22u8; (3 * MIB) as usize]);
        let dir = workspace();
        let target = dir.join("changed.bin");
        let stage = Staging::for_target(&target).unwrap();
        let control = Control::default();

        let (url, server) = serve_etag(new_data.clone(), true, 4, "\"v2\"");
        let (mut journal, _) = prepare(
            &stage,
            url.as_str(),
            Range {
                start: 0,
                end: 0,
                total: old_data.len() as u64,
            },
            "\"v1\"".into(),
            &control,
        )
        .unwrap();
        OpenOptions::new()
            .write(true)
            .open(&stage.data)
            .unwrap()
            .write_all(&old_data[..MIB as usize])
            .unwrap();
        journal.verified[0] = Some(format!("{:x}", Sha256::digest(&old_data[..MIB as usize])));
        save_manifest(&stage.journal, &journal).unwrap();

        let new_sha = format!("{:x}", Sha256::digest(new_data.as_slice()));
        let report = download(&url, &target, Some(&new_sha), &control).unwrap();
        assert_eq!(report.resumed, 0);
        assert_eq!(report.sha256, new_sha);
        assert_eq!(fs::read(&target).unwrap(), *new_data);
        server.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn game_throttle_allows_rate_limited_transfer_without_deadlock() {
        let data = Arc::new(vec![0x5Au8; 64 * 1024]);
        let dir = workspace();
        let target = dir.join("throttled.bin");
        let (url, server) = serve(data.clone(), false, 1);
        let control = Control::default();
        control.set_game_limit_bps(2 * 1024 * 1024);
        control.game(true);
        let report = download(&url, &target, None, &control).unwrap();
        assert_eq!(report.bytes, data.len() as u64);
        server.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn handles_416_range_not_satisfiable_via_plain_get_fallback() {
        let data = Arc::new(b"fallback after 416".to_vec());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = Url::parse(&format!(
            "http://{}/416.bin",
            listener.local_addr().unwrap()
        ))
        .unwrap();
        let data_bg = data.clone();
        let server = thread::spawn(move || {
            for idx in 0..2 {
                let (mut sock, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(&sock);
                let mut line = String::new();
                while reader.read_line(&mut line).unwrap() > 0 && line != "\r\n" {
                    line.clear();
                }
                if idx == 0 {
                    let _ = sock.write_all(
                        b"HTTP/1.1 416 Range Not Satisfiable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                } else {
                    write!(
                        sock,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        data_bg.len()
                    )
                    .unwrap();
                    let _ = sock.write_all(&data_bg);
                }
            }
        });
        let dir = workspace();
        let target = dir.join("416.bin");
        let report = download(&url, &target, None, &Control::default()).unwrap();
        assert!(!report.segmented);
        assert_eq!(fs::read(&target).unwrap(), *data);
        server.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn multi_wan_fails_over_when_first_channel_has_exhausted_quota() {
        let data = Arc::new(
            (0..3 * MIB)
                .map(|index| (index % 199) as u8)
                .collect::<Vec<_>>(),
        );
        let (url, server) = serve(data.clone(), true, 4);
        let dir = workspace();
        let target = dir.join("multi.bin");
        let sha = format!("{:x}", Sha256::digest(data.as_slice()));
        let route = RouteOptions::MultiWan(vec![
            ChannelTarget {
                luid: 1,
                name: "Exhausted".into(),
                index: None,
                bind_ip: None,
                quota_remaining: Some(0),
            },
            ChannelTarget {
                luid: 2,
                name: "Healthy".into(),
                index: None,
                bind_ip: None,
                quota_remaining: Some(10 * MIB),
            },
        ]);
        let report =
            download_with_route(&url, &target, Some(&sha), &Control::default(), &route).unwrap();
        assert!(report.segmented);
        assert_eq!(report.sha256, sha);
        assert_eq!(report.per_channel_bytes.len(), 2);
        assert_eq!(report.per_channel_bytes[0].2, 0);
        assert_eq!(report.per_channel_bytes[1].2, 3 * MIB);
        server.join().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn accepts_plain_get_and_rejects_the_wrong_hash_before_publication() {
        let data = Arc::new(b"server does not support range requests".to_vec());
        let dir = workspace();
        let target = dir.join("download.bin");
        let (url, server) = serve(data.clone(), false, 1);
        let sha = format!("{:x}", Sha256::digest(data.as_slice()));
        let report = download(&url, &target, Some(&sha), &Control::default()).unwrap();
        assert!(!report.segmented);
        assert_eq!(fs::read(&target).unwrap(), *data);
        assert_eq!(server.join().unwrap(), ["0-0"]);
        fs::remove_file(&target).unwrap();

        let (url, server) = serve(data, false, 1);
        assert!(download(&url, &target, Some(&"0".repeat(64)), &Control::default()).is_err());
        assert!(!target.exists());
        server.join().unwrap();
        fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn only_well_formed_ranges_and_strong_validators_are_accepted() {
        assert_eq!(
            parse_range("bytes 10-19/20"),
            Some(Range {
                start: 10,
                end: 19,
                total: 20
            })
        );
        assert!(parse_range("bytes 10-20/20").is_none());
        assert!(strong_etag("\"one\""));
        assert!(!strong_etag("W/\"one\""));
        assert!(!strong_etag("\"foo\"\r\nOther: x\""));
    }
}
