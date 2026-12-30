//! Offline parsing and request encoding for a single password login.

use roxmltree::{Document, Node, ParsingOptions};
use std::io;
use zeroize::Zeroizing;

pub struct Endpoints {
    pub login: String,
    pub logout: Option<String>,
}

pub enum Discovery {
    Domain(String),
    Gateway(Endpoints),
}

fn invalid() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid authentication response",
    )
}

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "unsupported authentication flow",
    )
}

fn extra_step(node: Node) -> bool {
    [
        "challenge",
        "vldimg",
        "captcha",
        "sms",
        "otp",
        "certificate",
        "sso",
        "error",
    ]
    .iter()
    .any(|name| node.tag_name().name().eq_ignore_ascii_case(name))
}

fn parse(xml: &[u8]) -> io::Result<Document<'_>> {
    if xml.len() > 256 * 1024 {
        return Err(invalid());
    }
    let options = ParsingOptions {
        allow_dtd: false,
        nodes_limit: 4096,
        ..Default::default()
    };
    let text = std::str::from_utf8(xml).map_err(|_| invalid())?;
    let doc = Document::parse_with_options(text, options).map_err(|_| invalid())?;
    if extra_step(doc.root_element())
        || doc.descendants().any(|n| {
            n.is_element() && (n.tag_name().namespace().is_some() || n.attributes().len() != 0)
        })
    {
        return Err(unsupported());
    }
    Ok(doc)
}

// Only recognize the plain-password schema. Unknown steps must never be ignored.
fn container(parent: Node, allowed: &[&str]) -> io::Result<()> {
    for n in parent.children() {
        if n.is_element() && !allowed.contains(&n.tag_name().name()) {
            return Err(unsupported());
        }
        if n.is_text() && !n.text().unwrap_or_default().trim().is_empty() {
            return Err(invalid());
        }
    }
    Ok(())
}

fn child<'a, 'i>(parent: Node<'a, 'i>, name: &str) -> io::Result<Option<Node<'a, 'i>>> {
    let mut matches = parent.children().filter(|n| n.has_tag_name(name));
    let first = matches.next();
    if matches.next().is_some() {
        return Err(invalid());
    }
    Ok(first)
}

fn value<'a>(n: Node<'a, '_>) -> io::Result<&'a str> {
    n.first_child()
        .filter(|c| c.is_text() && c.next_sibling().is_none())
        .and_then(|c| c.text())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(invalid)
}

fn required<'a>(parent: Node<'a, '_>, name: &str) -> io::Result<&'a str> {
    value(child(parent, name)?.ok_or_else(invalid)?)
}

fn select_domain(list: Node, domain: Option<&str>) -> io::Result<Discovery> {
    container(list, &["domain"])?;
    let mut selected = None;
    for entry in list.children().filter(Node::is_element) {
        container(entry, &["name", "url"])?;
        let name = required(entry, "name")?;
        let url = required(entry, "url")?;
        if domain.is_none_or(|wanted| wanted == name) && selected.replace(url).is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "domain selection is ambiguous",
            ));
        }
    }
    selected
        .map(|url| Discovery::Domain(url.to_owned()))
        .ok_or_else(invalid)
}

fn gateway(info: Node) -> io::Result<Discovery> {
    // The URL catalogue may advertise optional features. Only an actual
    // authentication requirement determines whether this flow can proceed.
    for field in info.children().filter(Node::is_element) {
        if extra_step(field) || field.has_tag_name("result") {
            return Err(unsupported());
        }
    }
    if let Some(auth) = child(info, "auth")? {
        for field in auth.children().filter(|n| !n.is_comment()) {
            if field.is_text() && field.text().unwrap_or_default().trim().is_empty() {
                continue;
            }
            let setting = value(field)?;
            let tag = field.tag_name().name().to_ascii_lowercase();
            let plain = match tag.as_str() {
                "type" | "method" | "authtype" => setting.eq_ignore_ascii_case("password"),
                "supportpassword" => setting == "1" || setting.eq_ignore_ascii_case("true"),
                name if name.starts_with("support") => {
                    setting == "0" || setting.eq_ignore_ascii_case("false")
                }
                _ => false,
            };
            if !plain {
                return Err(unsupported());
            }
        }
    }
    let urls = child(info, "url")?.ok_or_else(invalid)?;
    Ok(Discovery::Gateway(Endpoints {
        login: required(urls, "login")?.to_owned(),
        logout: child(urls, "logout")?
            .map(value)
            .transpose()?
            .map(str::to_owned),
    }))
}

pub fn discover(xml: &[u8], domain: Option<&str>) -> io::Result<Discovery> {
    let doc = parse(xml)?;
    let root = doc.root_element();
    let node = if matches!(root.tag_name().name(), "gatewayinfo" | "domainlist") {
        root
    } else {
        container(root, &["gatewayinfo", "domainlist"])?;
        let mut items = root.children().filter(Node::is_element);
        let item = items.next().ok_or_else(invalid)?;
        if items.next().is_some() {
            return Err(invalid());
        }
        item
    };
    match node.tag_name().name() {
        "domainlist" => select_domain(node, domain),
        "gatewayinfo" => gateway(node),
        _ => Err(invalid()),
    }
}

pub fn accepted(xml: &[u8]) -> io::Result<()> {
    let doc = parse(xml)?;
    let root = doc.root_element();
    container(
        root,
        &[
            "result",
            "EMOServer",
            "MSGServer",
            "private",
            "URL",
            "OpenWebResource",
        ],
    )?;
    for field in root.children().filter(Node::is_element) {
        if field.children().any(|c| c.is_element()) {
            return Err(unsupported());
        }
    }
    if required(root, "result")? != "Success" {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "login was not accepted",
        ));
    }
    Ok(())
}

fn encode(out: &mut String, bytes: &[u8], outer: bool) {
    const HEX: &[u8] = b"0123456789ABCDEF";
    for &b in bytes {
        if b.is_ascii_alphanumeric() || (outer && b"*-._".contains(&b)) {
            out.push(char::from(b));
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(char::from(HEX[(b >> 4) as usize]));
            out.push(char::from(HEX[(b & 15) as usize]));
        }
    }
}

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(b2 & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

// Public H3C iNode V7 wire-format client version TLV (not a secret).
const V7_MIX: &[u8] = b"Oly5D62FaE94W7";

fn mix_v7(data: &mut [u8], key: &[u8]) {
    let len = data.len();
    for (i, byte) in data.iter_mut().enumerate() {
        *byte ^= key[i % key.len()] ^ key[(len - 1 - i) % key.len()];
    }
}

fn client_private() -> String {
    let mut nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .subsec_nanos();
    let encoded = loop {
        let mut data = [0u8; 20];
        data[..13].copy_from_slice(b"CH1V7.30-0658");
        let random = nonce.to_le_bytes();
        let key = format!(
            "{:02x}{:02x}{:02x}{:02x}",
            random[0], random[1], random[2], random[3]
        );
        mix_v7(&mut data[..16], key.as_bytes());
        data[16..].copy_from_slice(&random);
        mix_v7(&mut data, V7_MIX);
        if !data.contains(&0) {
            break data;
        }
        nonce = nonce.wrapping_add(1);
    };
    let mut tlv = [0u8; 22];
    tlv[0] = 1;
    tlv[1] = 22;
    tlv[2..].copy_from_slice(&encoded);
    base64_encode(&tlv)
}

fn login_form_with_metadata(
    username: &str,
    password: &str,
    metadata: Option<&str>,
) -> io::Result<Zeroizing<String>> {
    if username.is_empty()
        || password.is_empty()
        || username.len() > 65536
        || password.len() > 65536
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid credentials",
        ));
    }
    let extra = metadata.unwrap_or_default();
    // Reserve the worst case up front to avoid leaving secrets in reallocated buffers.
    let mut xml = Zeroizing::new(String::with_capacity(
        64 + 6 * username.len() + 3 * password.len() + extra.len(),
    ));
    xml.push_str("<data><username>");
    for c in username.chars() {
        match c {
            '&' => xml.push_str("&amp;"),
            '<' => xml.push_str("&lt;"),
            '>' => xml.push_str("&gt;"),
            '"' => xml.push_str("&quot;"),
            '\'' => xml.push_str("&apos;"),
            '\0'..='\u{1f}' | '\u{fffe}' | '\u{ffff}' => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid username",
                ));
            }
            _ => xml.push(c),
        }
    }
    xml.push_str("</username><password>");
    encode(&mut xml, password.as_bytes(), false);
    xml.push_str("</password>");
    xml.push_str(extra);
    xml.push_str("</data>\r\n");
    let mut form = Zeroizing::new(String::with_capacity(8 + 3 * xml.len()));
    form.push_str("request=");
    encode(&mut form, xml.as_bytes(), true);
    Ok(form)
}

fn valid_mac(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 14
        && bytes[4] == b'-'
        && bytes[9] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 9 || b.is_ascii_hexdigit())
}

pub fn login_form_v7(
    username: &str,
    password: &str,
    mac: Option<&str>,
) -> io::Result<Zeroizing<String>> {
    let safe_mac = mac.filter(|m| valid_mac(m)).unwrap_or("0000-0000-0000");
    let os = if cfg!(target_os = "macos") {
        "MacOS"
    } else if cfg!(target_os = "windows") {
        "Windows"
    } else {
        "Linux"
    };
    let metadata = format!(
        "<vldCode></vldCode><language>CN</language><OS>{os}</OS><macAddress>{safe_mac}</macAddress><private>{}</private>",
        client_private()
    );
    login_form_with_metadata(username, password, Some(&metadata))
}

#[cfg(test)]
pub fn login_form(username: &str, password: &str) -> io::Result<Zeroizing<String>> {
    login_form_with_metadata(username, password, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_a_unique_domain_by_exact_name() {
        let xml = b"<data><domainlist><domain><name>US</name><url>/a</url></domain>\
                   <domain><name>Us</name><url>/b</url></domain></domainlist></data>";
        assert!(matches!(discover(xml, Some("Us")), Ok(Discovery::Domain(p)) if p == "/b"));
        for requested in [None, Some("us"), Some("U"), Some("Us ")] {
            assert!(discover(xml, requested).is_err());
        }
        let one = b"<domainlist><domain><name>a</name><url>/only</url></domain></domainlist>";
        assert!(matches!(discover(one, None), Ok(Discovery::Domain(p)) if p == "/only"));
        assert!(discover(one, Some("b")).is_err());
        let repeated = b"<domainlist><domain><name>a</name><url>/a</url></domain>\
                   <domain><name>a</name><url>/b</url></domain></domainlist>";
        assert!(discover(repeated, Some("a")).is_err());
    }

    #[test]
    fn distinguishes_optional_links_from_authentication_requirements() {
        let xml = b"<response><gatewayinfo><description>test</description><url>\
            <login>/in?a=1&amp;b=2</login><logout>/out</logout><challenge>/c</challenge>\
            <vldimg>/v</vldimg></url><auth><supportvldimg>false</supportvldimg></auth>\
            </gatewayinfo></response>";
        let Discovery::Gateway(e) = discover(xml, None).unwrap() else {
            panic!()
        };
        assert_eq!(e.login, "/in?a=1&b=2");
        assert_eq!(e.logout.as_deref(), Some("/out"));
        let basic = b"<gatewayinfo><url><login>/login</login></url></gatewayinfo>";
        assert!(matches!(discover(basic, None), Ok(Discovery::Gateway(e)) if e.logout.is_none()));
        for field in [
            "<supportvldimg>true</supportvldimg>",
            "<supportsms>1</supportsms>",
            "<challenge/>",
            "<certificate>required</certificate>",
            "<type>SSO</type>",
            "<supportpassword>false</supportpassword>",
            "<method>unknown</method>",
        ] {
            let data = format!(
                "<gatewayinfo><url><login>/in</login></url><auth>{field}</auth></gatewayinfo>"
            );
            assert!(discover(data.as_bytes(), None).is_err());
        }
    }

    #[test]
    fn rejects_ambiguous_or_nested_discovery_data() {
        for data in [
            "<gatewayinfo><url><login>/a</login><login>/b</login></url></gatewayinfo>",
            "<gatewayinfo><url><login>/a<x/></login></url></gatewayinfo>",
            "<data><gatewayinfo/><domainlist/></data>",
            "<data><wrap><gatewayinfo><url><login>/a</login></url></gatewayinfo></wrap></data>",
            "<!DOCTYPE gatewayinfo><gatewayinfo><url><login>/in</login></url></gatewayinfo>",
        ] {
            assert!(discover(data.as_bytes(), None).is_err());
        }
    }

    #[test]
    fn requires_one_direct_success_and_never_echoes_server_text() {
        accepted(b"<?xml version=\"1.0\"?><data>\n<result>Success</result>\n</data>").unwrap();
        for data in [
            "<data><result>secret</result></data>",
            "<data><result>success</result></data>",
            "<challenge><result>Success</result></challenge>",
            "<data><result>Success</result><challenge/></data>",
            "<data><result>Success</result><result>Success</result></data>",
            "<data><wrap><result>Success</result></wrap></data>",
            "<data><result>Success<secret/></result></data>",
            "<data><result>Success<!--secret-->denied</result></data>",
            "<data><result xmlns='other'>Success</result></data>",
            "<!DOCTYPE data [<!ENTITY secret 'Success'>]><data><result>&secret;</result></data>",
            "<data><result>Success</result></secret>",
        ] {
            let err = accepted(data.as_bytes()).unwrap_err();
            assert!(!err.to_string().contains("secret"));
        }
        assert!(accepted(&[0xff]).is_err());
        assert!(accepted(&vec![b' '; 256 * 1024 + 1]).is_err());
    }

    #[test]
    fn accepts_v7_gateway_auth_casing_and_login_metadata() {
        let discovery = br#"<data>
	<gatewayinfo>
		<auth>
			<supportPassword>true</supportPassword>
			<supportCert>false</supportCert>
			<supportDKey>false</supportDKey>
			<supportvldimg>false</supportvldimg>
		</auth>
		<url>
			<login>/_xml/login.cgi</login>
			<logout>/_xml/logout.cgi</logout>
			<checkonline>/_xml/checkonline.cgi</checkonline>
			<challenge>/_xml/login_challenge.cgi</challenge>
		</url>
	</gatewayinfo>
</data>"#;
        let Discovery::Gateway(info) = discover(discovery, None).unwrap() else {
            panic!("expected gateway info")
        };
        assert_eq!(info.login, "/_xml/login.cgi");
        assert_eq!(info.logout.as_deref(), Some("/_xml/logout.cgi"));

        let login_ok = format!(
            "<data>\r\n  <result>\r\n    Success\r\n  </result>\r\n  <EMOServer>\r\n    \r\n  </EMOServer>\r\n  <MSGServer>\r\n    \r\n  </MSGServer>\r\n  <private>\r\n    {}\r\n  </private>\r\n  <URL>\r\n    \r\n  </URL>\r\n  <OpenWebResource>\r\n    0\r\n  </OpenWebResource>\r\n</data>",
            client_private()
        );
        accepted(login_ok.as_bytes()).unwrap();
        assert!(
            accepted(b"<data><result>Success</result><private><challenge/></private></data>")
                .is_err()
        );

        let form = login_form_v7("demo", "pass", Some("aa11-bb22-cc33")).unwrap();
        assert!(
            form.contains("%3COS%3E")
                && form.contains("aa11-bb22-cc33")
                && form.contains("%3Cprivate%3E")
        );
        for bad_mac in [
            None,
            Some("bad<mac>"),
            Some("--------------"),
            Some("aaaaaaaaaaaaaa"),
        ] {
            let fallback = login_form_v7("demo", "pass", bad_mac).unwrap();
            assert!(fallback.contains("0000-0000-0000"));
        }
    }

    #[test]
    fn escapes_xml_then_encodes_the_entire_utf8_request() {
        let form = login_form("A<&>\"'中 ", "x +%.-_*中").unwrap();
        assert_eq!(
            form.as_str(),
            concat!(
                "request=%3Cdata%3E%3Cusername%3EA%26lt%3B%26amp%3B%26gt%3B%26quot%3B%26apos%3B%E4%B8%AD+",
                "%3C%2Fusername%3E%3Cpassword%3Ex%2B%252B%2525%252E%252D%255F%252A%25E4%25B8%25AD",
                "%3C%2Fpassword%3E%3C%2Fdata%3E%0D%0A"
            )
        );
        for (name, password) in [("", "x"), ("a", ""), ("secret\0", "x")] {
            let err = login_form(name, password).unwrap_err();
            assert!(!err.to_string().contains("secret"));
        }
    }
}
