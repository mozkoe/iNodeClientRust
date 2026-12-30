//! Single-origin, single-response HTTP/1.1 over an already authenticated stream.
//! No proxies, retries, compression or raw response diagnostics.
//! Only bounded same-origin GET redirects are permitted during discovery.
use std::io::{self, BufRead, Read, Write};

use zeroize::Zeroizing;

const MAX_HEADER: usize = 32 * 1024;
const MAX_BODY: usize = 256 * 1024;
type Bytes = Zeroizing<Vec<u8>>;

pub(crate) fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "网关 HTTP 响应或会话格式不受支持",
    )
}

pub(crate) fn path<'a>(endpoint: &'a str, gateway: &str) -> io::Result<&'a str> {
    let mut path = endpoint;
    if let Some(absolute) = endpoint.strip_prefix("https://") {
        let i = absolute.find('/').ok_or_else(invalid)?;
        let origin = &absolute[..i];
        if origin != gateway && gateway.strip_suffix(":443") != Some(origin) {
            return Err(invalid());
        }
        path = &absolute[i..];
    }
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.contains(['#', '\\'])
        || !path.bytes().all(|b| b.is_ascii_graphic())
        || path.len() > 4096
    {
        return Err(invalid());
    }
    Ok(path)
}

#[derive(Default)]
pub(crate) struct Cookies(Vec<(String, Zeroizing<String>)>);

impl Cookies {
    pub(crate) fn authenticated(&self) -> bool {
        self.0
            .iter()
            .any(|(k, v)| k == "svpnginfo" && !v.is_empty())
    }
    fn set(&mut self, raw: &[u8]) -> io::Result<()> {
        let raw = std::str::from_utf8(raw).map_err(|_| invalid())?;
        let first = raw.split(';').next().ok_or_else(invalid)?;
        let (name, value) = first.split_once('=').ok_or_else(invalid)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
            || !value
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b",\"\\".contains(&b))
            || first.len() > 4096
        {
            return Err(invalid());
        }
        self.0.retain(|(k, _)| k != name);
        if !value.is_empty() {
            if self.0.len() >= 16 {
                return Err(invalid());
            }
            self.0
                .push((name.to_owned(), Zeroizing::new(value.to_owned())));
        }
        Ok(())
    }
}

pub(crate) fn send(
    mut stream: impl Write,
    gateway: &str,
    cookies: &Cookies,
    method: &str,
    endpoint: &str,
    body: Option<&str>,
) -> io::Result<()> {
    let path = path(endpoint, gateway)?;
    let discovery = path == "/svpn/index.cgi" && method == "GET";
    let version = if discovery { "3.0" } else { "7.0" };
    let mut head = Zeroizing::new(Vec::new());
    write!(
        head,
        "{method} {path} HTTP/1.1\r\nHost: {gateway}\r\nUser-Agent: SSLVPN-Client/{version}\r\n"
    )?;
    if method != "NET_EXTEND" {
        head.extend_from_slice(b"Connection: close\r\n");
    }
    if body.is_some() {
        head.extend_from_slice(b"Content-Type: text/html\r\n");
    }
    if !cookies.0.is_empty() {
        head.extend_from_slice(b"Cookie: ");
        for (i, (key, val)) in cookies.0.iter().enumerate() {
            if i != 0 {
                head.extend_from_slice(b"; ");
            }
            write!(head, "{key}={}", val.as_str())?;
        }
        head.extend_from_slice(b"\r\n");
    }
    let payload = body.unwrap_or_default();
    write!(head, "Content-Length: {}\r\n\r\n", payload.len())?;
    stream.write_all(&head)?;
    stream.write_all(payload.as_bytes())?;
    stream.flush()
}

fn line(reader: &mut impl BufRead, buf: &mut Vec<u8>, limit: usize) -> io::Result<usize> {
    let start = buf.len();
    let n = reader
        .take(limit.saturating_sub(start) as u64)
        .read_until(b'\n', buf)?;
    if !buf[start..].ends_with(b"\r\n") {
        return Err(invalid());
    }
    Ok(n)
}

fn chunked(reader: &mut impl BufRead, out: &mut Vec<u8>) -> io::Result<()> {
    let mut size = Vec::new();
    loop {
        size.clear();
        let n = line(reader, &mut size, 128)?;
        let raw = &size[..n - 2];
        let field = raw
            .split(|&b| b == b';')
            .next()
            .unwrap_or(raw)
            .trim_ascii_end();
        if field.is_empty() || !field.iter().all(u8::is_ascii_hexdigit) {
            return Err(invalid());
        }
        let len = usize::from_str_radix(std::str::from_utf8(field).map_err(|_| invalid())?, 16)
            .map_err(|_| invalid())?;
        if len > MAX_BODY - out.len() {
            return Err(invalid());
        }
        let start = out.len();
        out.resize(start + len, 0);
        reader.read_exact(&mut out[start..])?;
        let mut crlf = [0; 2];
        reader.read_exact(&mut crlf)?;
        if &crlf != b"\r\n" {
            return Err(invalid());
        }
        if len == 0 {
            return Ok(());
        }
    }
}

pub(crate) enum Response {
    Ok(Bytes),
    Redirect(String),
}

pub(crate) fn receive(reader: &mut impl BufRead, cookies: &mut Cookies) -> io::Result<Bytes> {
    match receive_response(reader, cookies, None)? {
        Response::Ok(body) => Ok(body),
        Response::Redirect(_) => Err(invalid()),
    }
}

pub(crate) fn receive_or_redirect(
    reader: &mut impl BufRead,
    cookies: &mut Cookies,
    gateway: &str,
) -> io::Result<Response> {
    receive_response(reader, cookies, Some(gateway))
}

fn receive_response(
    reader: &mut impl BufRead,
    cookies: &mut Cookies,
    redirect_origin: Option<&str>,
) -> io::Result<Response> {
    let mut head = Zeroizing::new(Vec::new());
    while line(reader, &mut head, MAX_HEADER)? != 2 {}
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut response = httparse::Response::new(&mut headers);
    if !response.parse(&head).map_err(|_| invalid())?.is_complete() {
        return Err(invalid());
    }
    if let (Some(gateway), Some(301 | 302 | 303 | 307 | 308)) = (redirect_origin, response.code) {
        let mut location = None;
        for header in response.headers.iter() {
            if header.name.eq_ignore_ascii_case("location") {
                if location.is_some() {
                    return Err(invalid());
                }
                let raw = std::str::from_utf8(header.value)
                    .map_err(|_| invalid())?
                    .trim();
                location = Some(path(raw, gateway)?.to_owned());
            }
        }
        return location.map(Response::Redirect).ok_or_else(invalid);
    }
    if !matches!(response.code, Some(200 | 204)) {
        // TLS has already authenticated the peer. An unexpected HTTP status
        // must not be reported as a failed certificate check by discovery.
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "网关未接受请求，未跟随重定向或重试",
        ));
    }
    let mut length = None;
    let mut chunks = false;
    for header in response.headers.iter() {
        match header.name.to_ascii_lowercase().as_str() {
            "content-length" => {
                if length.is_some() || !header.value.iter().all(u8::is_ascii_digit) {
                    return Err(invalid());
                }
                let n = std::str::from_utf8(header.value)
                    .map_err(|_| invalid())?
                    .parse::<usize>()
                    .map_err(|_| invalid())?;
                if n > MAX_BODY {
                    return Err(invalid());
                }
                length = Some(n);
            }
            "transfer-encoding" => {
                if chunks || !header.value.eq_ignore_ascii_case(b"chunked") {
                    return Err(invalid());
                }
                chunks = true;
            }
            "set-cookie" => cookies.set(header.value)?,
            "content-encoding" if !header.value.eq_ignore_ascii_case(b"identity") => {
                return Err(invalid());
            }
            _ => {}
        }
    }
    let mut body = Zeroizing::new(Vec::new());
    match (response.code, chunks, length) {
        (Some(204), false, None | Some(0)) => (),
        (Some(204), _, _) | (_, true, Some(_)) => return Err(invalid()),
        (_, true, None) => chunked(reader, &mut body)?,
        (_, false, Some(n)) => {
            body.resize(n, 0);
            reader.read_exact(&mut body)?;
        }
        (_, false, None) => {
            reader.take(MAX_BODY as u64 + 1).read_to_end(&mut body)?;
            if body.len() > MAX_BODY {
                return Err(invalid());
            }
        }
    }
    Ok(Response::Ok(body))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_the_configured_origin_is_allowed() {
        let addr = "192.0.2.1:443";
        assert_eq!(path("https://192.0.2.1/login", addr).unwrap(), "/login");
        for s in [
            "//other",
            "/a\r\nInjected: x",
            "https://192.0.2.10/login",
            "http://192.0.2.1/",
            "/\\x",
            "/a#b",
        ] {
            assert!(path(s, addr).is_err());
        }
    }
    #[test]
    fn rejected_http_status_is_a_protocol_error_and_sets_no_cookie() {
        for code in [302, 401, 403, 500] {
            let mut cookies = Cookies::default();
            let reply = format!(
                "HTTP/1.1 {code} Rejected\r\nSet-Cookie: svpnginfo=demo\r\nContent-Length: 0\r\n\r\n"
            );
            let error = receive(&mut reply.as_bytes(), &mut cookies).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert!(!cookies.authenticated());
        }
    }

    #[test]
    fn bounded_http_framing() {
        let mut cookies = Cookies::default();
        let mut raw=&b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nSet-Cookie: svpnginfo=abc==; Secure\r\n\r\n3\r\nabc\r\n0\r\n\r\n"[..];
        assert_eq!(receive(&mut raw, &mut cookies).unwrap().as_slice(), b"abc");
        assert!(cookies.authenticated());
        for head in [
            "HTTP/1.1 302 Found\r\nLocation: /other",
            "HTTP/1.1 200 OK\r\nContent-Length: 99999999",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0",
            "HTTP/1.1 200 OK\r\nContent-Length: 1",
        ] {
            let data = format!("{head}\r\n\r\n");
            assert!(receive(&mut data.as_bytes(), &mut cookies).is_err());
        }
    }

    #[test]
    fn discovery_redirect_allows_only_same_origin_and_sets_no_cookie() {
        let mut cookies = Cookies::default();
        let reply = b"HTTP/1.1 302 Found\r\nLocation: /client_getinfo.cgi\r\nSet-Cookie: svpnginfo=evil\r\nContent-Length: 0\r\n\r\n";
        let outcome =
            receive_or_redirect(&mut reply.as_slice(), &mut cookies, "192.0.2.1:38443").unwrap();
        assert!(matches!(outcome, Response::Redirect(ref p) if p == "/client_getinfo.cgi"));
        assert!(!cookies.authenticated());
        for bad in [
            "HTTP/1.1 302 Found\r\nLocation: https://192.0.2.9:38443/client_getinfo.cgi\r\n\r\n",
            "HTTP/1.1 302 Found\r\nLocation: http://192.0.2.1:38443/client_getinfo.cgi\r\n\r\n",
            "HTTP/1.1 302 Found\r\nLocation: //other/client_getinfo.cgi\r\n\r\n",
            "HTTP/1.1 302 Found\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 302 Found\r\nLocation: /a\r\nLocation: /b\r\n\r\n",
        ] {
            assert!(
                receive_or_redirect(&mut bad.as_bytes(), &mut cookies, "192.0.2.1:38443").is_err()
            );
        }
    }
}
