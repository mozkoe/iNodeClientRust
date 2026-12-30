//! IPv4 data frames inside the TLS stream, independent of the transport.
//! A malformed frame is fatal to the stream. Do not try to resynchronize.
use std::io::{self, ErrorKind, Read, Write};

const IPV4_HEADER: usize = 20;

fn invalid() -> io::Error {
    io::Error::new(ErrorKind::InvalidData, "invalid NET_EXTEND IPv4 frame")
}

pub(crate) fn validate(packet: &[u8]) -> io::Result<u16> {
    let size = u16::try_from(packet.len()).map_err(|_| invalid())?;
    if packet.len() < IPV4_HEADER || packet[0] >> 4 != 4 {
        return Err(invalid());
    }
    let header_size = usize::from(packet[0] & 0xf) * 4;
    if !(IPV4_HEADER..=packet.len()).contains(&header_size) || packet[2..4] != size.to_be_bytes() {
        return Err(invalid());
    }
    Ok(size)
}

/// Write one type-1, flags-0 frame. Never emit a partial header for invalid input.
pub fn write_ipv4(output: &mut impl Write, packet: &[u8]) -> io::Result<()> {
    let [hi, lo] = validate(packet)?.to_be_bytes();
    output.write_all(&[1, 0, hi, lo])?;
    output.write_all(packet)
}

/// Reads exactly one frame. EOF between frames is clean, EOF within one is an error.
/// The caller supplies its own reusable MTU-sized buffer.
pub fn read_ipv4(input: &mut impl Read, buffer: &mut [u8]) -> io::Result<Option<usize>> {
    let mut header = [0; 4];
    match input.read_exact(&mut header[..1]) {
        Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        result => result?,
    }
    input.read_exact(&mut header[1..])?;
    let [1, 0, hi, lo] = header else {
        return Err(invalid());
    };
    let len = usize::from(u16::from_be_bytes([hi, lo]));
    if len < IPV4_HEADER || len > buffer.len() {
        return Err(invalid());
    }
    input.read_exact(&mut buffer[..len])?;
    validate(&buffer[..len])?;
    Ok(Some(len))
}

#[cfg(test)]
mod tests {
    use super::*;

    const IPV4: [u8; 20] = [
        0x45, 0, 0, 20, 0, 0, 0, 0, 64, 253, 0, 0, 192, 0, 2, 1, 192, 0, 2, 2,
    ];

    #[test]
    fn type_length_and_boundaries() {
        let mut wire = Vec::new();
        for _ in 0..2 {
            write_ipv4(&mut wire, &IPV4).unwrap();
        }
        assert_eq!(&wire[..4], &[1, 0, 0, 20]);
        let mut reader = wire.as_slice();
        let mut out = [0; 1500];
        for _ in 0..2 {
            assert_eq!(read_ipv4(&mut reader, &mut out).unwrap(), Some(20));
            assert_eq!(out[..20], IPV4);
        }
        assert!(read_ipv4(&mut reader, &mut out).unwrap().is_none());
    }

    #[test]
    fn no_truncated_or_invalid_frames() {
        let mut wire = Vec::new();
        write_ipv4(&mut wire, &IPV4).unwrap();
        for boundary in 1..wire.len() {
            assert_eq!(
                read_ipv4(&mut &wire[..boundary], &mut [0; 20])
                    .unwrap_err()
                    .kind(),
                ErrorKind::UnexpectedEof
            );
        }
        for (pos, bad) in [
            (0, 2),
            (1, 1),
            (2, 1),
            (3, 19),
            (4, 0x65),
            (4, 0x44),
            (4, 0x46),
            (7, 21),
        ] {
            let mut bytes = wire.clone();
            bytes[pos] = bad;
            assert_eq!(
                read_ipv4(&mut bytes.as_slice(), &mut [0; 20])
                    .unwrap_err()
                    .kind(),
                ErrorKind::InvalidData
            );
        }
        let mut output = Vec::new();
        assert!(write_ipv4(&mut output, &[0; 20]).is_err());
        assert!(output.is_empty());
    }
}
