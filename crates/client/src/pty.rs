use crate::recorder::CastRecorder;
use std::ffi::CString;
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use ttymcp_proto::{Utf8StreamDecoder, decode_ring_slice_utf8, strip_ansi};

const RING_CAPACITY: usize = 1024 * 1024; // 1 MiB sliding window

pub struct RingBuffer {
    buf: Vec<u8>,
    write_pos: usize,
    len: usize,
    head_cursor: u64,
}

impl RingBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            buf: vec![0u8; capacity],
            write_pos: 0,
            len: 0,
            head_cursor: 0,
        }
    }

    pub fn earliest_cursor(&self) -> u64 {
        self.head_cursor - self.len as u64
    }

    pub fn head_cursor(&self) -> u64 {
        self.head_cursor
    }

    pub fn push(&mut self, mut data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let cap = self.buf.len();
        self.head_cursor += data.len() as u64;

        // If data exceeds ring capacity, only the last `cap` bytes remain in the ring.
        if data.len() >= cap {
            data = &data[data.len() - cap..];
            self.buf.copy_from_slice(data);
            self.write_pos = 0;
            self.len = cap;
            return;
        }

        let first = (cap - self.write_pos).min(data.len());
        self.buf[self.write_pos..self.write_pos + first].copy_from_slice(&data[..first]);
        let second = data.len() - first;
        if second > 0 {
            self.buf[..second].copy_from_slice(&data[first..]);
        }
        self.write_pos = (self.write_pos + data.len()) % cap;
        self.len = (self.len + data.len()).min(cap);
    }

    /// Read up to `max_bytes` starting from `requested_cursor`.
    /// Returns `(bytes, actual_from_cursor, next_cursor, dropped_bytes, has_more)`.
    pub fn read_from(
        &self,
        requested_cursor: u64,
        max_bytes: usize,
    ) -> (Vec<u8>, u64, u64, u64, bool) {
        let earliest = self.earliest_cursor();
        let head = self.head_cursor;

        let (actual_from, dropped) = if requested_cursor < earliest {
            (earliest, earliest - requested_cursor)
        } else if requested_cursor > head {
            (head, 0)
        } else {
            (requested_cursor, 0)
        };

        let avail = (head - actual_from) as usize;
        if avail == 0 {
            return (Vec::new(), actual_from, actual_from, dropped, false);
        }

        let take = avail.min(max_bytes);
        let has_more = avail > take;
        let cap = self.buf.len();

        // Start index of `earliest` inside `self.buf`:
        let earliest_idx = (self.write_pos + cap - self.len) % cap;
        let offset_from_earliest = (actual_from - earliest) as usize;
        let start_idx = (earliest_idx + offset_from_earliest) % cap;

        let mut out = Vec::with_capacity(take);
        let first = (cap - start_idx).min(take);
        out.extend_from_slice(&self.buf[start_idx..start_idx + first]);
        let second = take - first;
        if second > 0 {
            out.extend_from_slice(&self.buf[..second]);
        }

        let next_cursor = actual_from + take as u64;
        (out, actual_from, next_cursor, dropped, has_more)
    }
}

struct PtyShared {
    ring: RingBuffer,
    last_output_at: Instant,
    pty_alive: bool,
    exit_code: Option<i32>,
    cols: u16,
    rows: u16,
}

pub struct ReadOutcome {
    pub output: String,
    pub from_cursor: u64,
    pub next_cursor: u64,
    pub dropped_bytes: u64,
    pub truncated: bool,
    pub matched_until: bool,
    pub pty_alive: bool,
    pub exit_code: Option<i32>,
}

pub struct PtyEngine {
    master_fd: Mutex<i32>,
    child_pid: i32,
    shared: Mutex<PtyShared>,
    cond: Condvar,
    op_lock: Mutex<()>,
    write_lock: Mutex<()>,
    recorder: Option<Arc<CastRecorder>>,
    cleaned_up: AtomicBool,
}

impl PtyEngine {
    pub fn spawn(
        shell: &str,
        cwd: Option<&Path>,
        cols: u16,
        rows: u16,
        recorder: Option<Arc<CastRecorder>>,
        shutdown_flag: Arc<AtomicBool>,
    ) -> Result<Arc<Self>, String> {
        // Pre-allocate all CStrings BEFORE forkpty() so the child process performs zero heap allocations.
        let shell_c = CString::new(shell).map_err(|_| "invalid shell path")?;
        let arg0_c = shell_c.clone();
        let cwd_c = match cwd {
            Some(p) => Some(
                CString::new(p.as_os_str().as_bytes()).map_err(|_| "invalid cwd path")?,
            ),
            None => None,
        };
        let term_key = CString::new("TERM").unwrap();
        let term_val = CString::new("xterm-256color").unwrap();
        let shared_key = CString::new("TTYMCP_SHARED").unwrap();
        let shared_val = CString::new("1").unwrap();

        let mut ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };

        let mut master_fd: libc::c_int = -1;
        let argv: [*const libc::c_char; 2] = [arg0_c.as_ptr(), std::ptr::null()];

        // Note: `forkpty` takes `*const termios` / `*const winsize` on Linux,
        // and `*mut termios` / `*mut winsize` on macOS/BSD.
        let pid = unsafe {
            libc::forkpty(
                &mut master_fd,
                std::ptr::null_mut(),
                std::ptr::null_mut::<libc::termios>() as _,
                (&mut ws as *mut libc::winsize) as _,
            )
        };

        if pid < 0 {
            return Err(format!("forkpty failed: {}", io::Error::last_os_error()));
        }

        if pid == 0 {
            // Child process: async-signal-safe calls only
            unsafe {
                if let Some(ref dir) = cwd_c
                    && libc::chdir(dir.as_ptr()) != 0
                {
                    libc::_exit(126);
                }
                libc::setenv(term_key.as_ptr(), term_val.as_ptr(), 0);
                libc::setenv(shared_key.as_ptr(), shared_val.as_ptr(), 1);
                libc::execvp(shell_c.as_ptr(), argv.as_ptr());
                libc::_exit(127);
            }
        }

        let engine = Arc::new(Self {
            master_fd: Mutex::new(master_fd),
            child_pid: pid,
            shared: Mutex::new(PtyShared {
                ring: RingBuffer::new(RING_CAPACITY),
                last_output_at: Instant::now(),
                pty_alive: true,
                exit_code: None,
                cols,
                rows,
            }),
            cond: Condvar::new(),
            op_lock: Mutex::new(()),
            write_lock: Mutex::new(()),
            recorder,
            cleaned_up: AtomicBool::new(false),
        });

        // Dedicated PTY reader thread: updates ring buffer, echoes live to local stdout, and writes .cast
        let eng_reader = Arc::clone(&engine);
        std::thread::Builder::new()
            .name("pty-reader".into())
            .spawn(move || {
                eng_reader.reader_loop(master_fd, shutdown_flag);
            })
            .map_err(|e| format!("spawn pty-reader: {e}"))?;

        Ok(engine)
    }

    fn reader_loop(&self, fd: i32, shutdown_flag: Arc<AtomicBool>) {
        let mut buf = [0u8; 8192];
        let mut cast_decoder = Utf8StreamDecoder::new();
        let mut stdout = io::stdout();

        loop {
            let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
            if n > 0 {
                let chunk = &buf[..n as usize];
                let _ = stdout.write_all(chunk);
                let _ = stdout.flush();

                if let Some(ref rec) = self.recorder {
                    let text = cast_decoder.push(chunk);
                    if !text.is_empty() {
                        rec.record_output(&text);
                    }
                }

                {
                    let mut st = self.shared.lock().unwrap();
                    st.ring.push(chunk);
                    st.last_output_at = Instant::now();
                }
                self.cond.notify_all();
            } else if n == 0 {
                break;
            } else {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                // On Linux, EIO indicates slave PTY closed (child shell exited)
                break;
            }
        }

        if let Some(ref rec) = self.recorder {
            let tail = cast_decoder.flush_lossy();
            if !tail.is_empty() {
                rec.record_output(&tail);
            }
        }

        // Reap child exit status
        let mut status: libc::c_int = 0;
        let mut code_opt = None;
        let waited = unsafe { libc::waitpid(self.child_pid, &mut status, libc::WNOHANG) };
        if waited == self.child_pid {
            code_opt = Some(extract_exit_code(status));
        }

        {
            let mut st = self.shared.lock().unwrap();
            st.pty_alive = false;
            if code_opt.is_some() {
                st.exit_code = code_opt;
            }
        }
        self.cond.notify_all();
        shutdown_flag.store(true, Ordering::SeqCst);
    }

    pub fn write_raw(&self, mut data: &[u8], record_as_agent_input: bool) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        let _wguard = self.write_lock.lock().unwrap();
        let fd = *self.master_fd.lock().unwrap();
        if fd < 0 {
            return Err("PTY is closed".into());
        }

        if record_as_agent_input
            && let Some(ref rec) = self.recorder
        {
            let text = String::from_utf8_lossy(data);
            rec.record_input(&text);
        }

        while !data.is_empty() {
            let n = unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, data.len()) };
            if n > 0 {
                data = &data[n as usize..];
            } else if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                return Err(format!("PTY write error: {err}"));
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn send_and_wait(
        &self,
        payload: &[u8],
        marker_label: &str,
        wait_ms: u64,
        idle_ms: u64,
        until: Option<&str>,
        max_bytes: usize,
        do_strip_ansi: bool,
    ) -> Result<ReadOutcome, String> {
        let _op_guard = self.op_lock.lock().unwrap();
        if let Some(ref rec) = self.recorder {
            rec.record_marker(marker_label);
        }
        let start_cursor = self.shared.lock().unwrap().ring.head_cursor();
        self.write_raw(payload, true)?;
        Ok(self.wait_from_cursor(
            start_cursor,
            wait_ms,
            idle_ms,
            until,
            max_bytes,
            do_strip_ansi,
        ))
    }

    pub fn read_and_wait(
        &self,
        cursor: Option<u64>,
        tail_bytes: usize,
        wait_ms: u64,
        idle_ms: u64,
        until: Option<&str>,
        max_bytes: usize,
        do_strip_ansi: bool,
    ) -> ReadOutcome {
        let start_cursor = {
            let st = self.shared.lock().unwrap();
            match cursor {
                Some(c) => c,
                None => st.ring.head_cursor().saturating_sub(tail_bytes as u64),
            }
        };
        self.wait_from_cursor(
            start_cursor,
            wait_ms,
            idle_ms,
            until,
            max_bytes,
            do_strip_ansi,
        )
    }

    fn wait_from_cursor(
        &self,
        start_cursor: u64,
        wait_ms: u64,
        idle_ms: u64,
        until: Option<&str>,
        max_bytes: usize,
        do_strip_ansi: bool,
    ) -> ReadOutcome {
        let deadline = Instant::now() + Duration::from_millis(wait_ms);
        let idle_dur = Duration::from_millis(idle_ms.max(10));
        let mut st = self.shared.lock().unwrap();
        let mut matched_until = false;

        if wait_ms > 0 {
            loop {
                let now = Instant::now();
                let has_new = st.ring.head_cursor() > start_cursor;

                if has_new
                    && let Some(needle) = until
                {
                    let (probe_bytes, _, _, _, _) =
                        st.ring.read_from(start_cursor, max_bytes.max(65536));
                    let probe_str = decode_ring_slice_utf8(&probe_bytes);
                    let check_str = if do_strip_ansi {
                        strip_ansi(&probe_str)
                    } else {
                        probe_str
                    };
                    if check_str.contains(needle) {
                        matched_until = true;
                        break;
                    }
                }

                if !st.pty_alive {
                    break;
                }

                if has_new && until.is_none() {
                    let quiet_for = now.saturating_duration_since(st.last_output_at);
                    if quiet_for >= idle_dur {
                        break;
                    }
                    let rem_idle = idle_dur - quiet_for;
                    let rem_total = deadline.saturating_duration_since(now);
                    if rem_total.is_zero() {
                        break;
                    }
                    let wait_for = rem_idle.min(rem_total);
                    let (next_st, _) = self.cond.wait_timeout(st, wait_for).unwrap();
                    st = next_st;
                } else {
                    let rem_total = deadline.saturating_duration_since(now);
                    if rem_total.is_zero() {
                        break;
                    }
                    let (next_st, _) = self.cond.wait_timeout(st, rem_total).unwrap();
                    st = next_st;
                }
            }
        }

        let (raw_bytes, actual_from, next_cursor, dropped, truncated) =
            st.ring.read_from(start_cursor, max_bytes);
        let decoded = decode_ring_slice_utf8(&raw_bytes);
        let output = if do_strip_ansi {
            strip_ansi(&decoded)
        } else {
            decoded
        };
        if !matched_until
            && let Some(needle) = until
            && output.contains(needle)
        {
            matched_until = true;
        }

        ReadOutcome {
            output,
            from_cursor: actual_from,
            next_cursor,
            dropped_bytes: dropped,
            truncated,
            matched_until,
            pty_alive: st.pty_alive,
            exit_code: st.exit_code,
        }
    }

    pub fn resize(&self, cols: u16, rows: u16) -> Result<(), String> {
        let fd = *self.master_fd.lock().unwrap();
        if fd < 0 {
            return Err("PTY is closed".into());
        }
        let ws = libc::winsize {
            ws_row: rows,
            ws_col: cols,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let rc = unsafe { libc::ioctl(fd, libc::TIOCSWINSZ as _, &ws) };
        if rc < 0 {
            return Err(format!("TIOCSWINSZ failed: {}", io::Error::last_os_error()));
        }
        {
            let mut st = self.shared.lock().unwrap();
            st.cols = cols;
            st.rows = rows;
        }
        if let Some(ref rec) = self.recorder {
            rec.record_resize(cols, rows);
        }
        Ok(())
    }

    pub fn status(&self) -> (bool, Option<i32>, u16, u16, u64, u64) {
        let st = self.shared.lock().unwrap();
        (
            st.pty_alive,
            st.exit_code,
            st.cols,
            st.rows,
            st.ring.earliest_cursor(),
            st.ring.head_cursor(),
        )
    }

    /// Cleanly terminate the PTY child process group (`SIGHUP` -> `SIGKILL` fallback) and close master fd.
    pub fn shutdown(&self) {
        if self.cleaned_up.swap(true, Ordering::SeqCst) {
            return;
        }
        let fd = {
            let mut m = self.master_fd.lock().unwrap();
            let old = *m;
            *m = -1;
            old
        };

        unsafe {
            // Send SIGHUP to the child's process group so backgrounded subshells don't leak
            let _ = libc::kill(-self.child_pid, libc::SIGHUP);
            if fd >= 0 {
                let _ = libc::close(fd);
            }
        }

        let mut status: libc::c_int = 0;
        for _ in 0..15 {
            let r = unsafe { libc::waitpid(self.child_pid, &mut status, libc::WNOHANG) };
            if r == self.child_pid || r < 0 {
                let mut st = self.shared.lock().unwrap();
                st.pty_alive = false;
                if r == self.child_pid {
                    st.exit_code = Some(extract_exit_code(status));
                }
                self.cond.notify_all();
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        unsafe {
            let _ = libc::kill(-self.child_pid, libc::SIGKILL);
            let r = libc::waitpid(self.child_pid, &mut status, 0);
            let mut st = self.shared.lock().unwrap();
            st.pty_alive = false;
            if r == self.child_pid {
                st.exit_code = Some(extract_exit_code(status));
            }
            self.cond.notify_all();
        }
    }
}

impl Drop for PtyEngine {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn extract_exit_code(status: libc::c_int) -> i32 {
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else if libc::WIFSIGNALED(status) {
        128 + libc::WTERMSIG(status)
    } else {
        -1
    }
}
