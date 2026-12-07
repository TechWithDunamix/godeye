//! A syslog/CEF listener for open-appsec's Log Trigger, on loopback only: point the trigger's Syslog and CEF services at
//! 127.0.0.1:<port>. UDP datagrams, and TCP streams with newline or octet-counted framing (RFC 6587).

use std::io::{BufReader, Read};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

pub type OnLine = Arc<dyn Fn(String, &'static str) + Send + Sync>;

pub fn listen_udp(host: &str, port: u16, on_line: OnLine, stop: Arc<AtomicBool>) -> std::io::Result<()> {
    let socket = UdpSocket::bind((host, port))?;
    socket.set_read_timeout(Some(Duration::from_millis(500)))?;
    thread::Builder::new().name("syslog-udp".into()).spawn(move || {
        let mut buffer = vec![0u8; 65_536];
        while !stop.load(Ordering::Relaxed) {
            if let Ok((n, _)) = socket.recv_from(&mut buffer) {
                for line in String::from_utf8_lossy(&buffer[..n]).lines() {
                    if !line.trim().is_empty() {
                        on_line(line.to_string(), "syslog/udp");
                    }
                }
            }
        }
    })?;
    Ok(())
}

fn serve_stream(stream: TcpStream, on_line: OnLine) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(300)));
    let mut reader = BufReader::new(stream);
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 65_536];
    loop {
        let n = match reader.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        buffer.extend_from_slice(&chunk[..n]);
        loop {
            let digits = buffer.iter().take_while(|b| b.is_ascii_digit()).count();
            let message = if digits > 0 && digits < 8 && buffer.get(digits) == Some(&b' ') {
                // octet counting: "<length> <message>"
                let size: usize = String::from_utf8_lossy(&buffer[..digits]).parse().unwrap_or(0);
                if buffer.len() < digits + 1 + size {
                    break;
                }
                let message = buffer[digits + 1..digits + 1 + size].to_vec();
                buffer.drain(..digits + 1 + size);
                message
            } else if let Some(end) = buffer.iter().position(|b| *b == b'\n') {
                let message = buffer[..end].to_vec();
                buffer.drain(..=end);
                message
            } else {
                break;
            };
            let line = String::from_utf8_lossy(&message).trim().to_string();
            if !line.is_empty() {
                on_line(line, "syslog/tcp");
            }
        }
        if buffer.len() > 1_000_000 {
            buffer.clear(); // a client that never ends a line
        }
    }
}

pub fn listen_tcp(host: &str, port: u16, on_line: OnLine, stop: Arc<AtomicBool>) -> std::io::Result<()> {
    let listener = TcpListener::bind((host, port))?;
    listener.set_nonblocking(true)?;
    thread::Builder::new().name("syslog-tcp".into()).spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let on_line = on_line.clone();
                    let _ = thread::Builder::new().name("syslog-conn".into()).spawn(move || serve_stream(stream, on_line));
                }
                Err(_) => thread::sleep(Duration::from_millis(200)),
            }
        }
    })?;
    Ok(())
}
