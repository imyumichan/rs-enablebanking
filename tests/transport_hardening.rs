//! Hardening and error-classification integration tests for `Transport` and `HttpTransport`.

#![forbid(unsafe_code)]

use rs_enablebanking::{HttpMethod, HttpResponse};

#[test]
fn http_method_display_formats_uppercase_verbs() {
    assert_eq!(HttpMethod::Get.to_string(), "GET");
    assert_eq!(HttpMethod::Post.to_string(), "POST");
    assert_eq!(HttpMethod::Delete.to_string(), "DELETE");
}

#[test]
fn http_response_header_value_is_case_insensitive_and_returns_none_when_missing() {
    let response = HttpResponse {
        status: 200,
        headers: vec![
            ("Content-Type".into(), "application/json".into()),
            ("X-Request-Id".into(), "req-first".into()),
            ("x-request-id".into(), "req-second".into()),
        ],
        body: Vec::new(),
    };

    assert_eq!(
        response.header_value("content-type"),
        Some("application/json")
    );
    assert_eq!(response.header_value("X-REQUEST-ID"), Some("req-first"));
    assert_eq!(response.header_value("Retry-After"), None);
}

#[cfg(feature = "http")]
mod http_tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use rs_enablebanking::{
        BearerToken, HttpMethod, HttpRequest, HttpTransport, HttpTransportBuilder, Transport,
        TransportErrorKind,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    async fn read_http_request(stream: &mut TcpStream) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        let mut header_end = None;
        let mut content_length = 0usize;

        loop {
            let n = stream.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);

            if header_end.is_none()
                && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
            {
                header_end = Some(pos + 4);
                let headers_str = String::from_utf8_lossy(&buf[..pos]);
                for line in headers_str.lines().skip(1) {
                    if let Some((name, value)) = line.split_once(':')
                        && name.trim().eq_ignore_ascii_case("content-length")
                    {
                        content_length = value.trim().parse::<usize>().unwrap_or(0);
                    }
                }
            }

            if let Some(end) = header_end
                && buf.len() >= end + content_length
            {
                break;
            }
        }

        buf
    }

    async fn spawn_single_response_server(
        raw_response: &'static [u8],
    ) -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let req = read_http_request(&mut stream).await;
            let _ = stream.write_all(raw_response).await;
            let _ = stream.flush().await;
            let _ = stream.shutdown().await;
            req
        });
        (addr, handle)
    }

    fn get_request(url: impl Into<String>) -> HttpRequest {
        HttpRequest {
            method: HttpMethod::Get,
            url: url.into(),
            authorization: None,
            headers: Vec::new(),
            body: None,
        }
    }

    #[test]
    fn builder_rejects_zero_connect_timeout() {
        let err = HttpTransportBuilder::new()
            .connect_timeout(Duration::ZERO)
            .build()
            .unwrap_err();
        assert_eq!(err.kind, TransportErrorKind::InvalidRequest);
    }

    #[test]
    fn builder_rejects_zero_timeout() {
        let err = HttpTransportBuilder::new()
            .timeout(Duration::ZERO)
            .build()
            .unwrap_err();
        assert_eq!(err.kind, TransportErrorKind::InvalidRequest);
    }

    #[test]
    fn builder_rejects_zero_max_response_bytes() {
        let err = HttpTransportBuilder::new()
            .max_response_bytes(0)
            .build()
            .unwrap_err();
        assert_eq!(err.kind, TransportErrorKind::InvalidRequest);
    }

    #[tokio::test]
    async fn builder_accepts_non_zero_settings_and_loopback_toggle() {
        let (addr, server) =
            spawn_single_response_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").await;

        let transport = HttpTransport::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(10))
            .max_response_bytes(4096)
            .allow_insecure_loopback_for_tests(true)
            .build()
            .unwrap();

        let response = transport
            .send(get_request(format!("http://{addr}/health")))
            .await
            .unwrap();

        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"{}");
        let _ = server.await.unwrap();

        let (addr2, server2) =
            spawn_single_response_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let toggled = HttpTransport::new()
            .unwrap()
            .allow_insecure_loopback_for_tests(true);
        let response2 = toggled
            .send(get_request(format!("http://{addr2}/toggle")))
            .await
            .unwrap();
        assert_eq!(response2.status, 200);
        assert_eq!(response2.body, b"ok");
        let _ = server2.await.unwrap();
    }

    #[tokio::test]
    async fn send_rejects_invalid_url() {
        let transport = HttpTransport::new().unwrap();
        let err = transport
            .send(get_request("not a valid url"))
            .await
            .unwrap_err();
        assert_eq!(err.kind, TransportErrorKind::InvalidRequest);
    }

    #[tokio::test]
    async fn send_rejects_non_loopback_http_even_when_loopback_enabled() {
        let transport = HttpTransport::new()
            .unwrap()
            .allow_insecure_loopback_for_tests(true);

        for url in [
            "http://example.com/x",
            "http://127.0.0.2/x",
            "ftp://127.0.0.1/x",
        ] {
            let err = transport.send(get_request(url)).await.unwrap_err();
            assert_eq!(err.kind, TransportErrorKind::InsecureUrl);
        }
    }

    #[tokio::test]
    async fn send_rejects_loopback_http_by_default_without_opt_in() {
        let transport = HttpTransport::new().unwrap();

        for url in [
            "http://127.0.0.1:8080/x",
            "http://[::1]:8080/x",
            "http://localhost:8080/x",
        ] {
            let err = transport.send(get_request(url)).await.unwrap_err();
            assert_eq!(err.kind, TransportErrorKind::InsecureUrl);
        }
    }

    #[tokio::test]
    async fn send_rejects_caller_supplied_authorization_header() {
        let transport = HttpTransport::new().unwrap();
        let err = transport
            .send(HttpRequest {
                headers: vec![("auThorization".into(), "Bearer leaked".into())],
                ..get_request("https://api.enablebanking.com/application")
            })
            .await
            .unwrap_err();
        assert_eq!(err.kind, TransportErrorKind::InvalidRequest);
    }

    #[tokio::test]
    async fn send_rejects_invalid_header_name() {
        let transport = HttpTransport::new().unwrap();
        let err = transport
            .send(HttpRequest {
                headers: vec![("Bad Header".into(), "value".into())],
                ..get_request("https://api.enablebanking.com/application")
            })
            .await
            .unwrap_err();
        assert_eq!(err.kind, TransportErrorKind::InvalidRequest);
    }

    #[tokio::test]
    async fn send_rejects_invalid_header_value() {
        let transport = HttpTransport::new().unwrap();
        let err = transport
            .send(HttpRequest {
                headers: vec![("X-Custom".into(), "val\r\n".into())],
                ..get_request("https://api.enablebanking.com/application")
            })
            .await
            .unwrap_err();
        assert_eq!(err.kind, TransportErrorKind::InvalidRequest);
    }

    #[tokio::test]
    async fn send_rejects_non_ascii_bearer_token() {
        let transport = HttpTransport::new().unwrap();
        let token = BearerToken::new("jwt-\u{00e9}").unwrap();
        let err = transport
            .send(HttpRequest {
                authorization: Some(token),
                ..get_request("https://api.enablebanking.com/application")
            })
            .await
            .unwrap_err();
        assert_eq!(err.kind, TransportErrorKind::InvalidRequest);
    }

    #[tokio::test]
    async fn send_preserves_custom_accept_and_content_type_headers_for_post() {
        let (addr, server) =
            spawn_single_response_server(b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\n{}")
                .await;

        let transport = HttpTransport::builder()
            .allow_insecure_loopback_for_tests(true)
            .build()
            .unwrap();

        let response = transport
            .send(HttpRequest {
                method: HttpMethod::Post,
                url: format!("http://{addr}/sessions"),
                authorization: Some(BearerToken::new("jwt-post-token").unwrap()),
                headers: vec![
                    ("Accept".into(), "application/vnd.custom+json".into()),
                    ("Content-Type".into(), "text/plain".into()),
                ],
                body: Some(b"custom-body".to_vec()),
            })
            .await
            .unwrap();

        assert_eq!(response.status, 201);

        let raw_req = server.await.unwrap();
        let raw_text = String::from_utf8_lossy(&raw_req);
        let (head, body) = raw_text.split_once("\r\n\r\n").unwrap();

        assert!(head.starts_with("POST /sessions HTTP/1.1\r\n"));
        assert_eq!(body, "custom-body");

        let accept_headers: Vec<&str> = head
            .lines()
            .skip(1)
            .filter_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("accept")
                    .then_some(value.trim())
            })
            .collect();
        assert_eq!(accept_headers, vec!["application/vnd.custom+json"]);

        let content_type_headers: Vec<&str> = head
            .lines()
            .skip(1)
            .filter_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("content-type")
                    .then_some(value.trim())
            })
            .collect();
        assert_eq!(content_type_headers, vec!["text/plain"]);

        let auth_headers: Vec<&str> = head
            .lines()
            .skip(1)
            .filter_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.trim()
                    .eq_ignore_ascii_case("authorization")
                    .then_some(value.trim())
            })
            .collect();
        assert_eq!(auth_headers, vec!["Bearer jwt-post-token"]);
    }

    #[tokio::test]
    async fn send_adds_default_content_type_json_when_body_present_without_header() {
        let (addr, server) =
            spawn_single_response_server(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}").await;

        let transport = HttpTransport::builder()
            .allow_insecure_loopback_for_tests(true)
            .build()
            .unwrap();

        let response = transport
            .send(HttpRequest {
                method: HttpMethod::Post,
                url: format!("http://{addr}/default-ct"),
                authorization: None,
                headers: Vec::new(),
                body: Some(b"{}".to_vec()),
            })
            .await
            .unwrap();

        assert_eq!(response.status, 200);

        let raw_req = server.await.unwrap();
        let raw_text = String::from_utf8_lossy(&raw_req);
        assert!(
            raw_text
                .lines()
                .any(|line| line.eq_ignore_ascii_case("content-type: application/json"))
        );
    }

    #[tokio::test]
    async fn send_executes_delete_method_with_default_accept_header() {
        let (addr, server) =
            spawn_single_response_server(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await;

        let transport = HttpTransport::builder()
            .allow_insecure_loopback_for_tests(true)
            .build()
            .unwrap();

        let response = transport
            .send(HttpRequest {
                method: HttpMethod::Delete,
                url: format!("http://{addr}/sessions/sess-1"),
                authorization: None,
                headers: Vec::new(),
                body: None,
            })
            .await
            .unwrap();

        assert_eq!(response.status, 204);
        assert!(response.body.is_empty());

        let raw_req = server.await.unwrap();
        let raw_text = String::from_utf8_lossy(&raw_req);
        assert!(raw_text.starts_with("DELETE /sessions/sess-1 HTTP/1.1\r\n"));
        assert!(
            raw_text
                .lines()
                .any(|line| line.eq_ignore_ascii_case("accept: application/json"))
        );
    }

    #[tokio::test]
    async fn send_blocks_301_302_and_307_redirects() {
        let transport = HttpTransport::builder()
            .allow_insecure_loopback_for_tests(true)
            .build()
            .unwrap();

        for (status, raw_response) in [
            (
                301u16,
                b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://evil.example/a\r\nContent-Length: 0\r\n\r\n".as_slice(),
            ),
            (
                302u16,
                b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/b\r\nContent-Length: 0\r\n\r\n".as_slice(),
            ),
            (
                307u16,
                b"HTTP/1.1 307 Temporary Redirect\r\nLocation: https://evil.example/c\r\nContent-Length: 0\r\n\r\n".as_slice(),
            ),
        ] {
            let (addr, server) = spawn_single_response_server(raw_response).await;
            let err = transport
                .send(HttpRequest {
                    authorization: Some(BearerToken::new("jwt-do-not-follow").unwrap()),
                    ..get_request(format!("http://{addr}/redirect-{status}"))
                })
                .await
                .unwrap_err();
            assert_eq!(err.kind, TransportErrorKind::RedirectBlocked(status));
            let _ = server.await.unwrap();
        }
    }

    #[tokio::test]
    async fn send_rejects_content_length_exceeding_max_response_bytes() {
        let (addr, server) = spawn_single_response_server(
            b"HTTP/1.1 200 OK\r\nContent-Length: 32\r\n\r\n01234567890123456789012345678901",
        )
        .await;

        let transport = HttpTransport::builder()
            .allow_insecure_loopback_for_tests(true)
            .max_response_bytes(16)
            .build()
            .unwrap();

        let err = transport
            .send(get_request(format!("http://{addr}/large-cl")))
            .await
            .unwrap_err();
        assert_eq!(err.kind, TransportErrorKind::ResponseSizeExceeded);
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    async fn send_rejects_chunked_streaming_body_exceeding_max_response_bytes() {
        let (addr, server) = spawn_single_response_server(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na\r\n0123456789\r\na\r\n0123456789\r\n0\r\n\r\n",
        )
        .await;

        let transport = HttpTransport::builder()
            .allow_insecure_loopback_for_tests(true)
            .max_response_bytes(16)
            .build()
            .unwrap();

        let err = transport
            .send(get_request(format!("http://{addr}/large-chunked")))
            .await
            .unwrap_err();
        assert_eq!(err.kind, TransportErrorKind::ResponseSizeExceeded);
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    async fn classify_reqwest_error_maps_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut stream).await;
            let mut drain = [0u8; 64];
            while stream.read(&mut drain).await.unwrap_or(0) > 0 {}
        });

        let transport = HttpTransport::builder()
            .allow_insecure_loopback_for_tests(true)
            .timeout(Duration::from_millis(80))
            .build()
            .unwrap();

        let err = transport
            .send(get_request(format!("http://{addr}/slow")))
            .await
            .unwrap_err();
        assert_eq!(err.kind, TransportErrorKind::Timeout);
        let _ = server.await;
    }

    #[tokio::test]
    async fn classify_reqwest_error_maps_connect_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);

        let transport = HttpTransport::builder()
            .allow_insecure_loopback_for_tests(true)
            .build()
            .unwrap();

        let err = transport
            .send(get_request(format!("http://{addr}/closed")))
            .await
            .unwrap_err();
        assert_eq!(err.kind, TransportErrorKind::Connect);
    }

    #[tokio::test]
    async fn classify_reqwest_error_maps_tls_handshake_failure() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut client_hello = [0u8; 512];
            let _ = stream.read(&mut client_hello).await;
            // TLS 1.2 Fatal HandshakeFailure alert
            let alert: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28];
            let _ = stream.write_all(&alert).await;
            let _ = stream.flush().await;
            let _ = stream.shutdown().await;
        });

        let transport = HttpTransport::new().unwrap();
        let err = transport
            .send(get_request(format!("https://{addr}/tls")))
            .await
            .unwrap_err();
        assert_eq!(err.kind, TransportErrorKind::Tls);
        let _ = server.await;
    }

    #[tokio::test]
    async fn classify_reqwest_error_maps_truncated_body_to_io() {
        let (addr, server) =
            spawn_single_response_server(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhello")
                .await;

        let transport = HttpTransport::builder()
            .allow_insecure_loopback_for_tests(true)
            .build()
            .unwrap();

        let err = transport
            .send(get_request(format!("http://{addr}/truncated")))
            .await
            .unwrap_err();
        assert_eq!(err.kind, TransportErrorKind::Io);
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    async fn classify_reqwest_error_maps_malformed_http_to_other() {
        let (addr, server) = spawn_single_response_server(b"NOT_HTTP\r\n\r\n").await;

        let transport = HttpTransport::builder()
            .allow_insecure_loopback_for_tests(true)
            .build()
            .unwrap();

        let err = transport
            .send(get_request(format!("http://{addr}/malformed")))
            .await
            .unwrap_err();
        assert_eq!(err.kind, TransportErrorKind::Other);
        let _ = server.await.unwrap();
    }
}
