//! Ограниченный сбор вывода диагностических процессов. Не используется для
//! установки программ и других операций, которые нельзя прервать посередине.
use std::io::{self, Read};
use std::os::windows::io::AsRawHandle;
use std::process::{Child, Command, Output, Stdio};
use std::ptr::null_mut;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{ERROR_BROKEN_PIPE, WAIT_FAILED};
use windows_sys::Win32::System::Pipes::PeekNamedPipe;
use windows_sys::Win32::System::Threading::WaitForSingleObject;

const MAX_STREAM: usize = 4 * 1024 * 1024;

pub(crate) trait ProbeCommand {
    fn probe_output(&mut self, seconds: u64) -> io::Result<Output>;
}

impl ProbeCommand for Command {
    fn probe_output(&mut self, seconds: u64) -> io::Result<Output> {
        let mut child = self
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let result = collect(&mut child, Duration::from_secs(seconds));
        if result.is_err() {
            // Процесс мог завершиться между опросом и kill. Не ждём без лимита
            // даже при ошибке завершения процесса или унаследованных каналах.
            if child.kill().is_ok() {
                unsafe { WaitForSingleObject(child.as_raw_handle(), 1000) };
            }
        }
        result
    }
}

fn collect(child: &mut Child, timeout: Duration) -> io::Result<Output> {
    let start = Instant::now();
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    loop {
        if start.elapsed() >= timeout {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "Истекло время проверки.",
            ));
        }
        let status = child.try_wait()?;
        let out = read_chunk(child.stdout.as_mut(), &mut stdout)?;
        let err = read_chunk(child.stderr.as_mut(), &mut stderr)?;
        if out || err {
            continue;
        }
        if let Some(status) = status {
            return Ok(Output {
                status,
                stdout,
                stderr,
            });
        }
        // SAFETY: HANDLE принадлежит Child и остаётся открытым до выхода из collect.
        if unsafe { WaitForSingleObject(child.as_raw_handle(), 10) } == WAIT_FAILED {
            return Err(io::Error::last_os_error());
        }
    }
}

fn read_chunk(pipe: Option<&mut (impl AsRawHandle + Read)>, out: &mut Vec<u8>) -> io::Result<bool> {
    let Some(pipe) = pipe else { return Ok(false) };
    let mut available = 0;
    // SAFETY: единственный читатель канала — этот поток. Читаем только
    // имеющиеся байты, чтобы заполненный второй канал не заблокировал процесс.
    if unsafe {
        PeekNamedPipe(
            pipe.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            &mut available,
            null_mut(),
        )
    } == 0
    {
        let error = io::Error::last_os_error();
        return if error.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
            Ok(false)
        } else {
            Err(error)
        };
    }
    if available == 0 {
        return Ok(false);
    }
    if available as usize > MAX_STREAM - out.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Слишком большой ответ диагностической команды.",
        ));
    }
    let mut buf = [0; 16 * 1024];
    let n = buf.len().min(available as usize);
    let read = pipe.read(&mut buf[..n])?;
    out.extend_from_slice(&buf[..read]);
    Ok(read != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn child_fixture() {
        match std::env::var("TAKT_TEST_PROBE").as_deref() {
            Ok("slow") => std::thread::sleep(Duration::from_secs(20)),
            Ok("large") => {
                std::io::stdout()
                    .write_all(&vec![b'x'; MAX_STREAM + 1])
                    .unwrap();
            }
            Ok("both") => {
                for _ in 0..16 {
                    std::io::stderr().write_all(&[b'!'; 8192]).unwrap();
                    std::io::stdout().write_all(&[b'@'; 8192]).unwrap();
                }
            }
            _ => {}
        }
    }

    fn fixture(mode: &str) -> Command {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args(["--exact", "probe::tests::child_fixture", "--nocapture"])
            .env("TAKT_TEST_PROBE", mode);
        cmd
    }

    #[test]
    fn drains_both_pipes_and_preserves_output() {
        let out = fixture("both").probe_output(10).unwrap();
        assert!(out.status.success());
        assert_eq!(out.stdout.iter().filter(|&&b| b == b'@').count(), 16 * 8192);
        assert_eq!(out.stderr.iter().filter(|&&b| b == b'!').count(), 16 * 8192);
    }

    #[test]
    fn stops_overlong_or_noisy_probes() {
        assert_eq!(
            fixture("slow").probe_output(1).unwrap_err().kind(),
            io::ErrorKind::TimedOut
        );
        assert_eq!(
            fixture("large").probe_output(15).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
