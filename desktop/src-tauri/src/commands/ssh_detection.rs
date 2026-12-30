use std::path::Path;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Failure {
    Missing,
    Denied,
    Start,
    Wait,
    Timeout,
    Exit(Option<i32>),
}
type Detection = Result<PathBuf, Failure>;

impl Failure {
    fn message(self) -> String {
        match self {
            Self::Missing => "未找到 ssh.exe，请检查 Windows 的 OpenSSH 客户端可选功能。".into(),
            Self::Denied => "没有权限运行 OpenSSH，请检查当前用户的执行权限。".into(),
            Self::Timeout => "检测 OpenSSH 超时，请点击「重新检测」。".into(),
            Self::Start => "无法启动 OpenSSH，请检查客户端能否正常运行。".into(),
            Self::Wait => "无法获取 OpenSSH 运行结果，请重新检测。".into(),
            Self::Exit(Some(code)) => {
                format!("OpenSSH 自检异常退出（退出码 {code}），请检查 ssh -V。")
            }
            Self::Exit(None) => "OpenSSH 自检被中断，请重新检测。".into(),
        }
    }
}

// Coalesce overlapping probes, including their errors. Only success may be
// reused by a *later* request. Never require an app restart to recover.
#[derive(Default)]
pub(super) struct DetectionCache(Mutex<Option<(Instant, Detection)>>);

impl DetectionCache {
    pub(super) fn resolve(&self, probe: impl FnOnce() -> Detection) -> Detection {
        let started = Instant::now();
        let mut last = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((finished, result)) = last.as_ref() {
            if started < *finished || result.as_ref().is_ok_and(|path| path.is_file()) {
                return result.clone();
            }
        }
        let result = probe();
        *last = Some((Instant::now(), result.clone()));
        result
    }
}

fn io_failure(err: std::io::Error) -> Failure {
    match err.kind() {
        std::io::ErrorKind::PermissionDenied => Failure::Denied,
        std::io::ErrorKind::NotFound => Failure::Missing,
        _ => Failure::Start,
    }
}

fn check(path: &Path, overall: Instant) -> Result<(), Failure> {
    if Instant::now() >= overall {
        return Err(Failure::Timeout);
    }
    let mut cmd = Command::new(path);
    cmd.arg("-V")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = cmd.spawn().map_err(io_failure)?;
    let deadline = (Instant::now() + Duration::from_millis(1500)).min(overall);
    let failure = loop {
        match child.try_wait() {
            Ok(Some(st)) if st.success() => return Ok(()),
            Ok(Some(st)) => return Err(Failure::Exit(st.code())),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) => break Failure::Timeout,
            Err(_) => break Failure::Wait,
        }
    };
    let _ = child.kill();
    let _ = child.wait();
    Err(failure)
}

pub(super) fn detect(
    cache: &DetectionCache,
    candidates: impl FnOnce() -> Vec<PathBuf>,
) -> Result<PathBuf, String> {
    cache
        .resolve(|| {
            let started = Instant::now();
            let deadline = started + Duration::from_secs(3);
            let mut reason = Failure::Missing;
            let mut count = 0;
            let picked = super::pick_runnable(
                candidates(),
                |p| p.try_exists().unwrap_or(true),
                |path| {
                    count += 1;
                    match check(path, deadline) {
                        Ok(()) => true,
                        Err(e) => {
                            if e != Failure::Missing {
                                reason = e;
                            }
                            log::warn!("OpenSSH probe candidate #{count}: {e:?}");
                            false
                        }
                    }
                },
                || Instant::now() >= deadline,
            );
            if picked.is_none() {
                if Instant::now() >= deadline {
                    reason = Failure::Timeout;
                }
                log::warn!(
                    "OpenSSH detection failed: {reason:?}, candidates={count}, elapsed_ms={}",
                    started.elapsed().as_millis()
                );
            }
            picked.ok_or(reason)
        })
        .map_err(Failure::message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recheck_after_failure_recovers_and_reuses_success() {
        for err in [
            Failure::Missing,
            Failure::Timeout,
            Failure::Denied,
            Failure::Start,
            Failure::Wait,
            Failure::Exit(Some(255)),
        ] {
            let cache = DetectionCache::default();
            let exe = std::env::current_exe().unwrap();
            assert_eq!(cache.resolve(|| Err(err)), Err(err));
            assert_eq!(cache.resolve(|| Ok(exe.clone())), Ok(exe.clone()));
            assert_eq!(cache.resolve(|| panic!("unnecessary probe")), Ok(exe));
        }
    }

    #[test]
    fn missing_candidate_can_reappear() {
        let cache = DetectionCache::default();
        assert_eq!(
            detect(&cache, Vec::new).unwrap_err(),
            Failure::Missing.message()
        );
        assert_ne!(Failure::Timeout.message(), Failure::Denied.message());
        assert!(Failure::Exit(Some(255)).message().contains("255"));
        #[cfg(unix)]
        {
            let ok = PathBuf::from("/usr/bin/true");
            assert_eq!(
                detect(&cache, || vec!["/usr/bin/false".into(), ok.clone()]),
                Ok(ok)
            );
        }
    }
}
