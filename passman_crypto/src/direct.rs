//! Single-use, phone-initiated RM4A approval. The caller supplies a real
//! hardware-backed quote and device signature using the same request builder
//! as the online path. No cached answer or plaintext fallback.
use crate::boot::{NONCE_SIZE, ReleaseRequest, ReleaseResponse, client};
use anyhow::{Result, ensure};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    time::Duration,
};

pub const PORT: u16 = 49372;
const MAX: usize = 65536;

/// Explicit address only. Loopback allows a local relay and simulation.
/// A direct physical link must specify the interface index on a scoped IPv6 address.
pub fn listen(addr: SocketAddr) -> Result<TcpListener> {
    ensure!(
        addr.ip().is_loopback()
            || matches!(addr,SocketAddr::V6(v) if v.ip().is_unicast_link_local() && v.scope_id()!=0),
        "use scoped link-local IPv6 or loopback"
    );
    Ok(TcpListener::bind(addr)?)
}

/// Process one accepted connection. Dropping the stream invalidates that attempt.
/// The outer accept loop may wait for the operator indefinitely.
pub fn exchange(
    mut stream: TcpStream,
    vk: &[u8],
    make: impl FnOnce(&[u8; NONCE_SIZE]) -> Result<(Vec<u8>, ReleaseRequest)>,
) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let start = std::time::Instant::now();
    let mut header = [0; 4 + NONCE_SIZE];
    read_until(&mut stream, &mut header, start + Duration::from_secs(10))?;
    ensure!(&header[..4] == b"PMB1", "unsupported boot protocol");
    let nonce = &header[4..].try_into()?;
    let (secret, request) = make(nonce)?;
    ensure!(&request.decode()?.nonce == nonce, "challenge mismatch");
    let payload = serde_json::to_vec(&request)?;
    ensure!(payload.len() <= MAX, "oversize boot request");
    stream.write_all(&(payload.len() as u32).to_be_bytes())?;
    stream.write_all(&payload)?;
    let deadline = start + Duration::from_secs(120);
    let mut len = [0; 4];
    read_until(&mut stream, &mut len, deadline)?;
    let count = u32::from_be_bytes(len) as usize;
    ensure!((1..=MAX).contains(&count), "invalid answer size");
    let mut data = vec![0; count];
    read_until(&mut stream, &mut data, deadline)?;
    let response: ReleaseResponse = serde_json::from_slice(&data)?;
    let keys = client::open_response(vk, &secret, &request, &response)?;
    // Acknowledgement means the machine opened the answer, not that its
    // operating system booted. Losing the acknowledgement cannot undo release.
    let _ = stream.write_all(b"OK");
    Ok(keys)
}

fn read_until(
    stream: &mut TcpStream,
    mut bytes: &mut [u8],
    deadline: std::time::Instant,
) -> Result<()> {
    while !bytes.is_empty() {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        ensure!(!remaining.is_zero(), "approval timed out");
        stream.set_read_timeout(Some(remaining))?;
        let n = stream.read(bytes)?;
        ensure!(n != 0, "approval disconnected");
        bytes = &mut bytes[n..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_bad_handshake_before_quoting() {
        assert!(listen("0.0.0.0:49372".parse().unwrap()).is_err());
        let listener = listen("127.0.0.1:0".parse().unwrap()).unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut socket = listener.accept().unwrap().0;
        assert!(read_until(&mut socket, &mut [0], std::time::Instant::now()).is_err());
        peer.write_all(&[0; 36]).unwrap();
        assert!(exchange(socket, &[], |_| panic!("no quote")).is_err());
    }
}
