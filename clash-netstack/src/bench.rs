use std::{
    mem::MaybeUninit,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use futures::task::noop_waker_ref;
use tokio::io::{AsyncRead, ReadBuf};

use crate::{
    kick::StackKick,
    tcp_listener::{DEFAULT_TCP_BUFFER_SIZE, TcpStreamHandle},
    tcp_stream::TcpStream,
};

pub struct TcpReadBench {
    stream: TcpStream,
    _kick: Arc<StackKick>,
}

impl TcpReadBench {
    pub fn new() -> Result<Self, String> {
        let local = SocketAddr::from(([127, 0, 0, 1], 12345));
        let remote = SocketAddr::from(([127, 0, 0, 1], 80));
        let kick = Arc::new(StackKick::default());
        let handle =
            Arc::new(TcpStreamHandle::new(local, remote, DEFAULT_TCP_BUFFER_SIZE));
        let stream = TcpStream {
            local_addr: local,
            remote_addr: remote,
            handle,
            stack_kick: kick.clone(),
        };
        Ok(Self {
            stream,
            _kick: kick,
        })
    }

    pub fn read_uninit(
        &mut self,
        chunk: &[u8],
        dst: &mut [MaybeUninit<u8>],
    ) -> Result<usize, String> {
        let enqueued = self.stream.handle.recv_buffer.enqueue_slice(chunk);
        if enqueued != chunk.len() {
            return Err(format!("enqueued {enqueued} of {} bytes", chunk.len()));
        }
        let mut buf = ReadBuf::uninit(dst);
        let mut cx = Context::from_waker(noop_waker_ref());
        match Pin::new(&mut self.stream).poll_read(&mut cx, &mut buf) {
            Poll::Ready(Ok(())) => {
                let filled = buf.filled().len();
                if filled != chunk.len() {
                    return Err(format!("read {filled} of {} bytes", chunk.len()));
                }
                Ok(filled)
            }
            Poll::Ready(Err(err)) => Err(err.to_string()),
            Poll::Pending => Err("TcpStream::poll_read returned Pending".to_owned()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_enqueued_chunk_into_uninitialized_buffer() -> Result<(), String> {
        let mut bench = TcpReadBench::new()?;
        let chunk = vec![0x5au8; 4 * 1024];
        let mut storage = [MaybeUninit::<u8>::uninit(); 64 * 1024];
        assert_eq!(bench.read_uninit(&chunk, &mut storage)?, chunk.len());
        Ok(())
    }
}
