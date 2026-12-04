use crate::system::wide;
use std::ffi::c_void;
use std::io::{self, Read};
use std::mem::size_of;
use std::net::Ipv4Addr;
use std::ptr::{null, null_mut};
use url::{Host, Url};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, GetLastError};
use windows_sys::Win32::Networking::WinHttp::*;
use windows_sys::core::w;

pub(crate) fn endpoint(text: &str) -> io::Result<Url> {
    let url = Url::parse(text.trim()).map_err(|_| io::Error::other("Укажите полный URL."))?;
    require_endpoint(&url)?;
    Ok(url)
}

pub(crate) fn router_endpoint(text: &str) -> io::Result<Url> {
    let url = Url::parse(text.trim()).map_err(|_| io::Error::other("Укажите адрес роутера."))?;
    require_router_endpoint(&url)?;
    Ok(url)
}

fn local(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(name)) => name.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

fn lan_or_local(url: &Url) -> bool {
    if local(url) {
        return true;
    }
    match url.host() {
        Some(Host::Ipv4(ip)) => is_private_v4(ip),
        Some(Host::Domain(name)) => name.eq_ignore_ascii_case("openwrt.lan"),
        _ => false,
    }
}

fn is_private_v4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 10 || (a == 172 && (16..=31).contains(&b)) || (a == 192 && b == 168)
}

fn require_endpoint(url: &Url) -> io::Result<()> {
    if (url.scheme() != "https" && !(url.scheme() == "http" && local(url)))
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(io::Error::other(
            "Нужен HTTPS URL без учётных данных и фрагмента. HTTP доступен на loopback.",
        ));
    }
    Ok(())
}

fn require_router_endpoint(url: &Url) -> io::Result<()> {
    if (url.scheme() != "https" && !(url.scheme() == "http" && lan_or_local(url)))
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(io::Error::other(
            "Для роутера нужен HTTPS или HTTP в локальной сети (192.168.x.x / 10.x.x.x / localhost).",
        ));
    }
    Ok(())
}

struct Handle(*mut c_void);

impl Handle {
    fn checked(value: *mut c_void) -> io::Result<Self> {
        if value.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(Self(value))
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            WinHttpCloseHandle(self.0);
        }
    }
}

fn ok(result: i32) -> io::Result<()> {
    if result == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(crate) struct Client(Handle);

impl Client {
    pub fn new(url: &Url) -> io::Result<Self> {
        Self::new_with_proxy(url, None)
    }

    pub fn new_with_proxy(url: &Url, proxy_addr: Option<&str>) -> io::Result<Self> {
        let proxy_wide = proxy_addr.map(wide);
        let (access, proxy_ptr) = match &proxy_wide {
            Some(addr) => (WINHTTP_ACCESS_TYPE_NAMED_PROXY, addr.as_ptr()),
            None if local(url) => (WINHTTP_ACCESS_TYPE_NO_PROXY, null()),
            None => (WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, null()),
        };
        let session =
            Handle::checked(unsafe { WinHttpOpen(w!("Takt/0.5"), access, proxy_ptr, null(), 0) })?;
        ok(unsafe { WinHttpSetTimeouts(session.0, 8_000, 8_000, 15_000, 15_000) })?;
        Ok(Self(session))
    }

    pub fn request(
        &self,
        method: &str,
        url: &Url,
        headers: &str,
        body: &[u8],
    ) -> io::Result<Response> {
        require_endpoint(url)?;
        self.request_unchecked(method, url, headers, body)
    }

    pub fn request_router(
        &self,
        method: &str,
        url: &Url,
        headers: &str,
        body: &[u8],
    ) -> io::Result<Response> {
        require_router_endpoint(url)?;
        self.request_unchecked(method, url, headers, body)
    }

    fn request_unchecked(
        &self,
        method: &str,
        url: &Url,
        headers: &str,
        body: &[u8],
    ) -> io::Result<Response> {
        let name = url.host_str().unwrap();
        let name = wide(name.trim_start_matches('[').trim_end_matches(']'));
        let mut target = url.path().to_owned();
        if let Some(query) = url.query() {
            target.push('?');
            target.push_str(query);
        }
        let connection = Handle::checked(unsafe {
            WinHttpConnect(
                self.0.0,
                name.as_ptr(),
                url.port_or_known_default().unwrap(),
                0,
            )
        })?;
        let request = Handle::checked(unsafe {
            WinHttpOpenRequest(
                connection.0,
                wide(method).as_ptr(),
                wide(target).as_ptr(),
                null(),
                null(),
                null(),
                if url.scheme() == "https" {
                    WINHTTP_FLAG_SECURE
                } else {
                    0
                },
            )
        })?;
        let policy: u32 = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        ok(unsafe {
            WinHttpSetOption(
                request.0,
                WINHTTP_OPTION_REDIRECT_POLICY,
                (&policy as *const u32).cast(),
                size_of::<u32>() as u32,
            )
        })?;
        let disabled: u32 = WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_AUTHENTICATION;
        ok(unsafe {
            WinHttpSetOption(
                request.0,
                WINHTTP_OPTION_DISABLE_FEATURE,
                (&disabled as *const u32).cast(),
                size_of::<u32>() as u32,
            )
        })?;
        let headers = wide(headers);
        let body_len = u32::try_from(body.len()).map_err(io::Error::other)?;
        let data = if body.is_empty() {
            null()
        } else {
            body.as_ptr().cast()
        };
        ok(unsafe {
            WinHttpSendRequest(
                request.0,
                headers.as_ptr(),
                headers.len() as u32 - 1,
                data,
                body_len,
                body_len,
                0,
            )
        })?;
        ok(unsafe { WinHttpReceiveResponse(request.0, null_mut()) })?;
        let mut status: u32 = 0;
        let mut length = size_of::<u32>() as u32;
        ok(unsafe {
            WinHttpQueryHeaders(
                request.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                null(),
                (&mut status as *mut u32).cast(),
                &mut length,
                null_mut(),
            )
        })?;
        Ok(Response {
            request,
            _connection: connection,
            status,
            url: url.clone(),
        })
    }

    pub fn get(&self, url: &Url, headers: &str) -> io::Result<Response> {
        let mut url = url.clone();
        for _ in 0..6 {
            let response = self.request("GET", &url, headers, &[])?;
            if !matches!(response.status, 301 | 302 | 303 | 307 | 308) {
                return Ok(response);
            }
            let location = response
                .header(WINHTTP_QUERY_LOCATION)?
                .ok_or_else(|| io::Error::other("Сервер перенаправил загрузку без адреса."))?;
            url = url
                .join(&location)
                .map_err(|_| io::Error::other("Некорректный адрес перенаправления."))?;
            require_endpoint(&url)?;
        }
        Err(io::Error::other("Слишком много перенаправлений."))
    }
}

pub(crate) struct Response {
    request: Handle,
    _connection: Handle,
    pub status: u32,
    pub url: Url,
}

impl Response {
    pub fn header(&self, id: u32) -> io::Result<Option<String>> {
        let mut needed = 0u32;
        unsafe {
            WinHttpQueryHeaders(
                self.request.0,
                id,
                null(),
                null_mut(),
                &mut needed,
                null_mut(),
            );
        }
        let error = unsafe { GetLastError() };
        if error == ERROR_WINHTTP_HEADER_NOT_FOUND {
            return Ok(None);
        }
        if error != ERROR_INSUFFICIENT_BUFFER || needed == 0 || needed > 32768 {
            return Err(io::Error::other("Заголовок HTTP недоступен."));
        }
        let mut buffer = vec![0u16; (needed as usize).div_ceil(2)];
        ok(unsafe {
            WinHttpQueryHeaders(
                self.request.0,
                id,
                null(),
                buffer.as_mut_ptr().cast(),
                &mut needed,
                null_mut(),
            )
        })?;
        let end = buffer.iter().position(|c| *c == 0).unwrap_or(buffer.len());
        Ok(Some(String::from_utf16_lossy(&buffer[..end])))
    }
}

impl Read for Response {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let mut count = 0;
        ok(unsafe {
            WinHttpReadData(
                self.request.0,
                buffer.as_mut_ptr().cast(),
                buffer.len().min(u32::MAX as usize) as u32,
                &mut count,
            )
        })?;
        Ok(count as usize)
    }
}
