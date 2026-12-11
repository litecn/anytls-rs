use crate::protocol::frame::{
    Command, Frame, HEADER_OVERHEAD_SIZE, MAX_CONTROL_PAYLOAD_SIZE, MAX_FRAME_PAYLOAD_SIZE,
};
use bytes::{BufMut, Bytes, BytesMut};
use std::io;
use tokio_util::codec::{Decoder, Encoder};

/// Frame codec for encoding and decoding AnyTLS frames
pub struct FrameCodec;

impl Decoder for FrameCodec {
    type Item = Frame;
    type Error = io::Error;

    fn decode(&mut self, src: &mut BytesMut) -> Result<Option<Self::Item>, Self::Error> {
        use bytes::Buf;

        // Need at least header size to decode
        if src.len() < HEADER_OVERHEAD_SIZE {
            tracing::trace!(
                "[FrameCodec] decode: Not enough data for header (have {}, need {})",
                src.len(),
                HEADER_OVERHEAD_SIZE
            );
            return Ok(None);
        }

        // Save position before parsing header
        let before_header = src.len();

        // Save first few bytes for debugging
        let header_preview = if src.len() >= 20 {
            format!("{:?}", &src[..20])
        } else {
            format!("{:?}", &src[..])
        };

        // Parse header WITHOUT consuming bytes (use peek methods)
        // We'll only consume them if we have enough payload
        let mut header_reader = &src[..HEADER_OVERHEAD_SIZE];
        let cmd_byte = header_reader.get_u8();
        let cmd = Command::from(cmd_byte);
        let stream_id = header_reader.get_u32();
        let data_len = header_reader.get_u16() as usize;

        // Reject malformed frames before touching the buffer so the stream
        // stays consistent (an error here terminates the session).
        if !command_allows_payload(cmd) && data_len != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "control command must not contain a payload",
            ));
        }
        if cmd != Command::Push && data_len > MAX_CONTROL_PAYLOAD_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("control payload exceeds {MAX_CONTROL_PAYLOAD_SIZE} bytes"),
            ));
        }

        tracing::debug!(
            "[FrameCodec] decode: Parsing header (buffer had {} bytes, preview: {})",
            before_header,
            header_preview
        );
        tracing::debug!(
            "[FrameCodec] decode: Parsed header cmd={:?} (byte={}), stream_id={}, data_len={}",
            cmd,
            cmd_byte,
            stream_id,
            data_len
        );

        // Check if we have enough data (header + payload)
        let total_needed = HEADER_OVERHEAD_SIZE + data_len;
        if src.len() < total_needed {
            tracing::debug!(
                "[FrameCodec] decode: Not enough data for complete frame (have {}, need {})",
                src.len(),
                total_needed
            );
            // Reserve space for the remaining data
            src.reserve(total_needed - src.len());
            return Ok(None);
        }

        // Now consume the header and payload
        src.advance(HEADER_OVERHEAD_SIZE);

        // Extract data
        let data = if data_len > 0 {
            src.split_to(data_len).freeze()
        } else {
            Bytes::new()
        };

        tracing::debug!(
            "[FrameCodec] decode: Successfully decoded frame cmd={:?}, stream_id={}, data_len={}",
            cmd,
            stream_id,
            data_len
        );

        Ok(Some(Frame {
            cmd,
            stream_id,
            data,
        }))
    }
}

impl Encoder<Frame> for FrameCodec {
    type Error = io::Error;

    fn encode(&mut self, item: Frame, dst: &mut BytesMut) -> Result<(), Self::Error> {
        let data_len = item.data.len();

        // Validate before writing anything: the 16-bit length field would
        // silently truncate oversized payloads and desync the frame stream.
        if !command_allows_payload(item.cmd) && data_len != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "control command must not contain a payload",
            ));
        }
        if item.cmd != Command::Push && data_len > MAX_CONTROL_PAYLOAD_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("control payload exceeds {MAX_CONTROL_PAYLOAD_SIZE} bytes"),
            ));
        }
        if data_len > MAX_FRAME_PAYLOAD_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("frame payload exceeds {MAX_FRAME_PAYLOAD_SIZE} bytes"),
            ));
        }

        // Reserve space: header + data
        dst.reserve(HEADER_OVERHEAD_SIZE + data_len);

        // Write header
        dst.put_u8(item.cmd.into());
        dst.put_u32(item.stream_id);
        dst.put_u16(data_len as u16);

        // Write data
        if !item.data.is_empty() {
            dst.extend_from_slice(&item.data);
        }

        Ok(())
    }
}

/// Commands that are allowed to carry a payload on the wire.
fn command_allows_payload(cmd: Command) -> bool {
    matches!(
        cmd,
        Command::Waste
            | Command::Push
            | Command::Settings
            | Command::Alert
            | Command::UpdatePaddingScheme
            | Command::SynAck
            | Command::ServerSettings
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_encode_decode() {
        let mut codec = FrameCodec;
        let frame = Frame::data(123, Bytes::from("hello world"));

        let mut buf = BytesMut::new();
        codec.encode(frame.clone(), &mut buf).unwrap();

        let decoded = codec.decode(&mut buf).unwrap().unwrap();
        assert_eq!(decoded.cmd, frame.cmd);
        assert_eq!(decoded.stream_id, frame.stream_id);
        assert_eq!(decoded.data, frame.data);
    }

    #[tokio::test]
    async fn test_encode_decode_control_frame() {
        let mut codec = FrameCodec;
        let frame = Frame::control(Command::Syn, 456);

        let mut buf = BytesMut::new();
        codec.encode(frame.clone(), &mut buf).unwrap();

        let decoded = codec.decode(&mut buf).unwrap().unwrap();
        assert_eq!(decoded, frame);
    }

    #[tokio::test]
    async fn test_decode_incomplete_frame() {
        let mut codec = FrameCodec;
        let mut buf = BytesMut::from(&[1u8, 0, 0, 0, 0][..]); // Only 5 bytes, need 7

        assert!(codec.decode(&mut buf).unwrap().is_none());
    }

    #[tokio::test]
    async fn test_decode_incomplete_data() {
        let mut codec = FrameCodec;
        let mut buf = BytesMut::new();
        buf.put_u8(Command::Push as u8);
        buf.put_u32(789);
        buf.put_u16(100); // Claims 100 bytes data
        buf.put_u8(0); // But only 1 byte available

        let result = codec.decode(&mut buf);
        assert!(result.unwrap().is_none()); // Should return None, not error
    }

    #[test]
    fn encode_accepts_maximum_payload_size() {
        let mut codec = FrameCodec;
        let frame = Frame::with_data(
            Command::Push,
            1,
            Bytes::from(vec![0x5a; MAX_FRAME_PAYLOAD_SIZE]),
        );
        let mut buffer = BytesMut::new();

        codec.encode(frame, &mut buffer).unwrap();

        assert_eq!(buffer.len(), HEADER_OVERHEAD_SIZE + MAX_FRAME_PAYLOAD_SIZE);
        assert_eq!(&buffer[5..7], &u16::MAX.to_be_bytes());
    }

    #[test]
    fn encode_rejects_oversized_payload_without_polluting_buffer() {
        let mut codec = FrameCodec;
        let frame = Frame::with_data(
            Command::Push,
            1,
            Bytes::from(vec![0x5a; MAX_FRAME_PAYLOAD_SIZE + 1]),
        );
        // Pre-fill the buffer to make sure a failed encode writes nothing.
        let mut buffer = BytesMut::from(&[0xABu8; 8][..]);

        let err = codec.encode(frame, &mut buffer).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        // Buffer must be untouched.
        assert_eq!(&buffer[..], &[0xABu8; 8][..]);
    }

    #[test]
    fn encode_rejects_payload_on_control_commands() {
        let mut codec = FrameCodec;
        let frame = Frame::with_data(Command::Syn, 1, Bytes::from("nope"));
        let mut buffer = BytesMut::new();

        let err = codec.encode(frame, &mut buffer).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(buffer.is_empty());
    }

    #[test]
    fn decode_rejects_payload_on_control_commands() {
        let mut codec = FrameCodec;
        let mut buf = BytesMut::new();
        buf.put_u8(Command::Syn as u8);
        buf.put_u32(1);
        buf.put_u16(4);
        buf.extend_from_slice(b"nope");

        let err = codec.decode(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn decode_rejects_oversized_control_payload() {
        let mut codec = FrameCodec;
        let mut buf = BytesMut::new();
        buf.put_u8(Command::Alert as u8);
        buf.put_u32(0);
        buf.put_u16(MAX_CONTROL_PAYLOAD_SIZE as u16 + 1);

        let err = codec.decode(&mut buf).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn encode_rejects_oversized_control_payload() {
        let mut codec = FrameCodec;
        let frame = Frame::with_data(
            Command::Alert,
            0,
            Bytes::from(vec![b'x'; MAX_CONTROL_PAYLOAD_SIZE + 1]),
        );
        let mut buffer = BytesMut::new();

        let err = codec.encode(frame, &mut buffer).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(buffer.is_empty());
    }

    #[test]
    fn synack_with_error_payload_roundtrips() {
        let mut codec = FrameCodec;
        let frame = Frame::with_data(Command::SynAck, 7, Bytes::from("connection refused"));
        let mut buffer = BytesMut::new();

        codec.encode(frame.clone(), &mut buffer).unwrap();
        let decoded = codec.decode(&mut buffer).unwrap().unwrap();
        assert_eq!(decoded, frame);
    }

    #[test]
    fn settings_and_padding_scheme_payloads_roundtrip() {
        let mut codec = FrameCodec;
        for cmd in [
            Command::Settings,
            Command::UpdatePaddingScheme,
            Command::ServerSettings,
            Command::Waste,
        ] {
            let frame = Frame::with_data(cmd, 0, Bytes::from(vec![0x42; 128]));
            let mut buffer = BytesMut::new();
            codec.encode(frame.clone(), &mut buffer).unwrap();
            let decoded = codec.decode(&mut buffer).unwrap().unwrap();
            assert_eq!(decoded, frame, "roundtrip failed for {cmd:?}");
        }
    }
}
