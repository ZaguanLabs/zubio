//! Confined static-file selection and HTTP representation metadata.

use std::{
    collections::BTreeMap,
    io,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use bytes::Bytes;
use headers::{ETag, HeaderMapExt, IfMatch, IfNoneMatch, IfRange, LastModified};
use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri, header};
use tokio::sync::Semaphore;

use crate::{
    routing::{self, Target},
    source::ReadRoot,
    streaming::Payload,
};

const INLINE_READ_LIMIT: u64 = 65_536;

pub(crate) struct StaticFiles {
    root: Arc<ReadRoot>,
    assets: Option<Box<crate::assets::Catalog>>,
    index: Arc<[String]>,
    mime_table: Option<Arc<BTreeMap<String, HeaderValue>>>,
    mime_headers: BTreeMap<String, HeaderValue>,
    default_type: HeaderValue,
    cache_control: HeaderValue,
    utf8_text: bool,
    representation: crate::config::StaticRepresentation,
    mount: Option<String>,
    fixed_file: Option<String>,
}

pub(crate) struct StaticRequest<'a> {
    pub access: ResourceAccess<'a>,
    pub method: &'a Method,
    pub uri: &'a Uri,
    pub target: &'a Target,
    pub headers: &'a HeaderMap,
    pub public_origin: &'a str,
    pub well_known: &'a [String],
    pub site: &'a crate::config::Site,
    pub host: &'a str,
    pub route: usize,
    pub redirect_limit: usize,
    pub buffers: Arc<Semaphore>,
    pub auxiliary_buffers: Arc<Semaphore>,
}

#[derive(Clone, Copy)]
/// Frontend-local identity and privacy state; storage jobs receive owned I/O inputs only.
pub(crate) struct ResourceAccess<'a> {
    pub client_ip: IpAddr,
    pub forwarded_untrusted_private: bool,
    pub peer: SocketAddr,
    pub local: SocketAddr,
    pub private_response: &'a std::cell::Cell<bool>,
}

impl StaticRequest<'_> {
    pub(crate) fn permits_resolved(&self, path: &str) -> bool {
        owns_resource(
            path,
            (self.site, self.host, self.method.as_str()),
            self.route,
            self.access,
        )
    }
}

pub(crate) struct Representation {
    pub local_error: bool,
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub payload: Payload,
    pub close: bool,
}

impl StaticFiles {
    pub(crate) fn read_root(&self) -> Arc<ReadRoot> {
        self.root.clone()
    }

    pub(crate) fn new(
        root: &Path,
        index: &[String],
        mime_types: &BTreeMap<String, String>,
        cache: &str,
        utf8_text: bool,
        representation: &crate::config::StaticRepresentation,
        mount: Option<&str>,
    ) -> io::Result<Self> {
        let mut mime_headers = BTreeMap::new();
        for (ext, mime) in mime_types {
            mime_headers.insert(
                ext.clone(),
                HeaderValue::from_str(mime).map_err(io::Error::other)?,
            );
        }
        let default_type =
            HeaderValue::from_str(&representation.default_type).map_err(io::Error::other)?;
        Ok(Self {
            root: Arc::new(ReadRoot::new(root)?),
            assets: None,
            index: Arc::from(index),
            mime_table: None,
            mime_headers,
            default_type,
            cache_control: HeaderValue::from_str(cache).map_err(io::Error::other)?,
            utf8_text,
            representation: representation.clone(),
            mount: mount.map(str::to_owned),
            fixed_file: None,
        })
    }

    pub(crate) fn with_assets(mut self, path: Option<&Path>, budget: &mut u64) -> io::Result<Self> {
        self.assets = crate::assets::Catalog::load(&self.root, path, budget)?.map(Box::new);
        Ok(self)
    }

    pub(crate) fn with_fixed_file(mut self, file: Option<String>) -> Self {
        self.fixed_file = file;
        self
    }

    pub(crate) fn with_mime_table(
        mut self,
        table: Option<Arc<BTreeMap<String, HeaderValue>>>,
    ) -> Self {
        self.mime_table = table;
        self
    }

    pub(crate) async fn is_directory(
        &self,
        target: &Target,
        blocking: Arc<Semaphore>,
    ) -> Result<bool, StatusCode> {
        let path = self.relative_path(target)?;
        let root = self.root.clone();
        let lease = blocking
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        tokio::task::spawn_blocking(move || {
            let _lease = lease;
            match root.open(&path) {
                Ok(file) => Ok(file.metadata().map(|m| m.is_dir()).unwrap_or(false)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(_) => Ok(false),
            }
        })
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    }

    /// Render a configured local error document (including Markdown HTML if enabled).
    /// Returns None if the error document cannot be opened or rendered, falling back to empty error.
    pub(crate) async fn prepare_error_document(
        &self,
        doc_path: &str,
        error_status: StatusCode,
        method: &Method,
        blocking: Arc<Semaphore>,
        buffers: Arc<Semaphore>,
        auxiliary_buffers: Arc<Semaphore>,
    ) -> Option<Representation> {
        let rel = PathBuf::from(doc_path.trim_start_matches('/'));
        let root = self.root.clone();
        let has_md_html = self.representation.markdown_html.is_some();
        let lease = blocking.clone().try_acquire_owned().ok()?;
        let opened = tokio::task::spawn_blocking(
            move || -> io::Result<(std::fs::File, std::fs::Metadata)> {
                let _lease = lease;
                let file = root.open(&rel)?;
                let meta = file.metadata()?;
                if !meta.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "error document must be a regular file",
                    ));
                }
                Ok((file, meta))
            },
        )
        .await
        .ok()?
        .ok()?;
        let (file, metadata) = opened;
        let selected = Path::new(doc_path.trim_start_matches('/'));
        let head = *method == Method::HEAD;
        let effective_method = if head { Method::HEAD } else { Method::GET };
        if has_md_html
            && selected
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("md"))
            && let Some(options) = &self.representation.markdown_html
        {
            let mut rep = crate::markdown_html::prepare(
                file,
                self.root.clone(),
                options.clone(),
                &effective_method,
                blocking,
                buffers,
                auxiliary_buffers,
            )
            .await
            .ok()?;
            rep.status = error_status;
            rep.local_error = true;
            return Some(rep);
        }
        let len = metadata.len();
        if len > 256 * 1024 {
            return None;
        }
        let content_type = self.mime_header(selected).ok()?;
        let mut headers = HeaderMap::with_capacity(4);
        headers.insert(header::CONTENT_TYPE, content_type);
        headers.insert(
            header::CONTENT_LENGTH,
            HeaderValue::from_str(&len.to_string()).ok()?,
        );
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        let payload = if head || len == 0 {
            Payload::Empty
        } else {
            let count = u32::try_from(len).ok()?;
            let reservation = buffers.try_acquire_many_owned(count).ok()?;
            let lease = blocking.try_acquire_owned().ok()?;
            let bytes = tokio::task::spawn_blocking(move || -> io::Result<Vec<u8>> {
                let _lease = lease;
                use std::os::unix::fs::FileExt;
                let mut buf = vec![0u8; count as usize];
                let mut filled = 0usize;
                while filled < buf.len() {
                    match file.read_at(&mut buf[filled..], filled as u64) {
                        Ok(0) => {
                            return Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "short read on error document",
                            ));
                        }
                        Ok(n) => filled += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    }
                }
                Ok(buf)
            })
            .await
            .ok()?
            .ok()?;
            Payload::Bytes(crate::streaming::reserved_bytes(bytes, reservation))
        };
        Some(Representation {
            local_error: true,
            status: error_status,
            headers,
            payload,
            close: false,
        })
    }

    pub(crate) async fn prepare(
        &self,
        request: StaticRequest<'_>,
        blocking: Arc<Semaphore>,
    ) -> Result<Representation, StatusCode> {
        self.select(request, blocking, None)
            .await?
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)
    }

    /// None dispatches only a missing path or the exact approved controller.
    pub(crate) async fn prepare_controller(
        &self,
        request: StaticRequest<'_>,
        blocking: Arc<Semaphore>,
        script_name: &str,
    ) -> Result<Option<Representation>, StatusCode> {
        self.select(request, blocking, Some(script_name)).await
    }

    /// Select only administrator-approved script names. Ordinary content and
    /// missing resources continue through the existing static/controller path.
    pub(crate) async fn prepare_approved_script(
        &self,
        request: StaticRequest<'_>,
        blocking: Arc<Semaphore>,
        approved: Arc<std::collections::BTreeSet<String>>,
        path_info: bool,
    ) -> Result<Option<String>, StatusCode> {
        let path = self.relative_path(request.target)?;
        // Preserve PATH_INFO spelling, including repeated slashes. Do not use
        // filesystem separator collapsing to discover an executable prefix.
        let public = if path_info {
            request.target.file_path().to_owned()
        } else {
            format!("/{}", path.to_string_lossy())
        };
        let root = self.root.clone();
        let indexes = self.index.clone();
        let directory_url = request.target.route_path.ends_with('/');
        let lease = blocking
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let selected = tokio::task::spawn_blocking(move || -> io::Result<Option<PathBuf>> {
            let _lease = lease;
            if let Some(name) = routing::approved_script_name(&public, &approved, path_info) {
                let script = PathBuf::from(name.trim_start_matches('/'));
                let file = root.open(&script)?;
                if !file.metadata()?.is_file() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "approved script must be regular",
                    ));
                }
                return Ok(Some(script));
            }
            if !directory_url {
                return Ok(None);
            }
            let file = match root.open(&path) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(error) => return Err(error),
            };
            if !file.metadata()?.is_dir() {
                return Ok(None);
            }
            for index in indexes.iter() {
                let selected = path.join(index);
                let file = match root.open(&selected) {
                    Ok(file) => file,
                    Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error),
                };
                let public = format!("/{}", selected.to_string_lossy());
                if approved.contains(&public) {
                    if !file.metadata()?.is_file() {
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "approved index must be regular",
                        ));
                    }
                    return Ok(Some(selected));
                }
                // Preserve the first existing configured index, including a
                // denied script or directory; never skip to a later PHP index.
                return Ok(None);
            }
            Ok(None)
        })
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .map_err(file_error)?;
        if let Some(path) = selected {
            let public = self.public_path(&path);
            if routing::protected(&public, request.well_known) || !request.permits_resolved(&public)
            {
                return Err(StatusCode::FORBIDDEN);
            }
            return Ok(Some(public));
        }
        Ok(None)
    }

    async fn select(
        &self,
        request: StaticRequest<'_>,
        blocking: Arc<Semaphore>,
        controller: Option<&str>,
    ) -> Result<Option<Representation>, StatusCode> {
        let StaticRequest {
            access,
            method,
            uri,
            target,
            headers,
            public_origin,
            well_known,
            site,
            host,
            route,
            redirect_limit,
            buffers,
            auxiliary_buffers,
        } = request;
        if controller.is_none() && !matches!(*method, Method::GET | Method::HEAD) {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        let rep = &self.representation;
        let format = if rep.format_query {
            crate::html_to_markdown::format_query(uri.query())?
        } else {
            None
        };
        let accept = (rep.markdown_variants || rep.html_to_markdown)
            .then(|| crate::negotiation::Accept::for_request(headers, format))
            .transpose()?;
        let markdown = if let Some(accept) = &accept {
            if rep.markdown_variants && accept.requests_markdown() {
                self.markdown(
                    target,
                    (site, host, method.as_str()),
                    route,
                    well_known,
                    (accept, blocking.clone()),
                    access,
                )
                .await?
            } else {
                None
            }
        } else {
            None
        };
        let root = self.root.clone();
        let path = self.relative_path(target)?;
        let indexes = self.index.clone();
        let directory_url = target.route_path.ends_with('/');
        let has_md_html = self.representation.markdown_html.is_some();
        let may_convert =
            rep.html_to_markdown && accept.as_ref().is_some_and(|a| a.requests_markdown());
        let try_inline = !may_convert
            && self.assets.is_none()
            && *method == Method::GET
            && !headers.contains_key(header::RANGE)
            && !headers.contains_key(header::IF_NONE_MATCH)
            && !headers.contains_key(header::IF_MODIFIED_SINCE)
            && !headers.contains_key(header::IF_MATCH)
            && !headers.contains_key(header::IF_UNMODIFIED_SINCE);
        let (opened, inline_body) = if let Some(opened) = markdown {
            (opened, None)
        } else {
            let inline_buffers = try_inline.then(|| buffers.clone());
            let deny_cgi_sources = self.representation.deny_cgi_sources;
            let well_known_owned: Vec<String> = if try_inline {
                well_known.to_vec()
            } else {
                Vec::new()
            };
            let lease = blocking
                .clone()
                .try_acquire_owned()
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            let opened = tokio::task::spawn_blocking(move || {
                let _lease = lease;
                let file = root.open(&path)?;
                let metadata = file.metadata()?;
                let (file, metadata, selected, directory) = if metadata.is_dir() {
                    let mut found = None;
                    for index in indexes.iter() {
                        let indexed = path.join(index);
                        match root.open(&indexed) {
                            Ok(file) => {
                                let metadata = file.metadata()?;
                                found = Some((file, metadata, indexed, true));
                                break;
                            }
                            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                            Err(e) => return Err(e),
                        }
                    }
                    found.unwrap_or((file, metadata, path, true))
                } else {
                    (file, metadata, path, false)
                };
                let mut inline_body = None;
                let is_denied_cgi = deny_cgi_sources
                    && selected.file_name().is_some_and(|name| {
                        name.as_encoded_bytes()
                            .split(|b| *b == b'.')
                            .skip(1)
                            .any(|extension| extension.eq_ignore_ascii_case(b"cgi"))
                    });
                let is_md_html = has_md_html
                    && selected
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("md"));
                let eligible_inline = (!directory || directory_url)
                    && metadata.is_file()
                    && !is_protected_path(&selected, &well_known_owned)
                    && !is_denied_cgi
                    && !routing::script_source(&selected.to_string_lossy())
                    && !is_md_html;
                if let Some(buffers) = inline_buffers
                    && eligible_inline
                {
                    let len = metadata.len();
                    if len > 0
                        && len <= INLINE_READ_LIMIT
                        && let Ok(count) = u32::try_from(len)
                        && let Ok(reservation) = buffers.try_acquire_many_owned(count)
                    {
                        use std::os::unix::fs::FileExt;
                        let target_len = count as usize;
                        let mut bytes = vec![0u8; target_len];
                        let mut filled = 0usize;
                        let mut ok = true;
                        while filled < target_len {
                            match file.read_at(&mut bytes[filled..], filled as u64) {
                                Ok(0) => {
                                    ok = false;
                                    break;
                                }
                                Ok(n) => filled += n,
                                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                                Err(_) => {
                                    ok = false;
                                    break;
                                }
                            }
                        }
                        if ok {
                            inline_body =
                                Some(crate::streaming::reserved_bytes(bytes, reservation));
                        }
                    }
                }
                Ok(((file, metadata, selected, directory, false), inline_body))
            })
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            match opened {
                Ok(opened) => opened,
                Err(error) if controller.is_some() && error.kind() == io::ErrorKind::NotFound => {
                    return Ok(None);
                }
                Err(error) => return Err(file_error(error)),
            }
        };
        let (file, metadata, selected, directory, negotiated) = opened;
        if directory && !directory_url {
            return self.directory_redirect(public_origin, host, target, uri, redirect_limit);
        }
        if !metadata.is_file() || is_protected_path(&selected, well_known) {
            return Err(StatusCode::FORBIDDEN);
        }
        // An implicit index is another URL-addressable resource. Keep controller
        // selection below separate from ownership of its public URL.
        if directory
            && !owns_resource(
                &self.public_path(&selected),
                (site, host, method.as_str()),
                route,
                access,
            )
        {
            return Err(StatusCode::FORBIDDEN);
        }
        if self.representation.deny_cgi_sources
            && selected.file_name().is_some_and(|name| {
                name.as_encoded_bytes()
                    .split(|b| *b == b'.')
                    .skip(1)
                    .any(|extension| extension.eq_ignore_ascii_case(b"cgi"))
            })
        {
            return Err(StatusCode::FORBIDDEN);
        }
        if routing::script_source(&selected.to_string_lossy()) {
            return if controller.is_some_and(|name| path_matches_controller(&selected, name)) {
                Ok(None)
            } else {
                Err(StatusCode::FORBIDDEN)
            };
        }
        if !matches!(*method, Method::GET | Method::HEAD) {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        let raw_markdown = has_md_html
            && selected
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("md"));
        let convertible = rep.html_to_markdown
            && !negotiated
            && markdown_path(&selected).is_some()
            && self
                .mime(&selected)
                .split(';')
                .next()
                .is_some_and(|v| v.trim().eq_ignore_ascii_case("text/html"));
        let convert = convertible
            && accept
                .as_ref()
                .is_some_and(|a| a.prefers_markdown(&self.mime(&selected)));
        let render_html = raw_markdown
            && !negotiated
            && !uri.query().is_some_and(|q| q.eq_ignore_ascii_case("raw"))
            && !crate::negotiation::Accept::for_request(headers, format)?
                .prefers_markdown(crate::markdown_html::CONTENT_TYPE);
        if convert || render_html {
            let condition = crate::markdown_html::conditions(headers)?;
            if condition != StatusCode::OK {
                let mut output = HeaderMap::with_capacity(3);
                output.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                output.insert(header::VARY, HeaderValue::from_static("Accept"));
                if condition != StatusCode::NOT_MODIFIED {
                    output.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
                }
                return Ok(Some(Representation {
                    local_error: false,
                    status: condition,
                    headers: output,
                    payload: Payload::Empty,
                    close: false,
                }));
            }
            if convert {
                return crate::html_to_markdown::prepare(
                    file,
                    metadata.len(),
                    rep.conversion_limits(),
                    method,
                    blocking,
                    buffers,
                    auxiliary_buffers,
                )
                .await
                .map(Some);
            }
            if let Some(options) = &rep.markdown_html {
                return crate::markdown_html::prepare(
                    file,
                    self.root.clone(),
                    options.clone(),
                    method,
                    blocking,
                    buffers,
                    auxiliary_buffers,
                )
                .await
                .map(Some);
            }
        }
        let metadata_len = metadata.len();
        // Resolve the public resource and all of its access checks before
        // looking up a private representation. Conditions and ranges follow.
        let mut asset = if let Some(assets) = &self.assets {
            Box::pin(assets.select(&selected, uri.path(), &metadata, headers, blocking)).await?
        } else {
            None
        };
        let (file, metadata) = asset
            .as_mut()
            .and_then(|a| a.encoded.take())
            .unwrap_or((file, metadata));
        let mut response = self.build_representation(
            file,
            metadata,
            &selected,
            method,
            headers,
            negotiated,
            raw_markdown,
            inline_body,
            asset.as_ref(),
        )?;
        if convertible
            && rep.format_query
            && metadata_len <= u64::from(rep.conversion_input_bytes)
            && let Some(response) = &mut response
            && response.status.is_success()
        {
            response.headers.append(
                header::LINK,
                HeaderValue::from_static("<?fmt=md>; rel=\"alternate\"; type=\"text/markdown\""),
            );
        }
        Ok(response)
    }

    #[inline(never)]
    fn directory_redirect(
        &self,
        public_origin: &str,
        host: &str,
        target: &Target,
        uri: &Uri,
        redirect_limit: usize,
    ) -> Result<Option<Representation>, StatusCode> {
        let location = crate::redirect::directory_location(
            public_origin,
            self.representation.directory_redirect_authority,
            host,
            target,
            uri,
            redirect_limit,
        )?;
        let mut headers = HeaderMap::with_capacity(3);
        if self.representation.markdown_variants
            || self.representation.html_to_markdown
            || self.representation.markdown_html.is_some()
        {
            headers.insert(header::VARY, HeaderValue::from_static("Accept"));
        }
        headers.insert(header::LOCATION, location);
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        Ok(Some(Representation {
            local_error: false,
            status: StatusCode::from_u16(self.representation.directory_redirect_status)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
            headers,
            payload: Payload::Empty,
            close: false,
        }))
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn build_representation(
        &self,
        file: std::fs::File,
        metadata: std::fs::Metadata,
        selected: &Path,
        method: &Method,
        headers: &HeaderMap,
        negotiated: bool,
        raw_markdown: bool,
        inline_body: Option<Bytes>,
        asset: Option<&crate::assets::Selected>,
    ) -> Result<Option<Representation>, StatusCode> {
        use std::os::unix::fs::MetadataExt;
        let etag: Option<ETag> = if !self.representation.etag {
            None
        } else if let Some(asset) = asset {
            Some(asset.etag.clone())
        } else {
            let inode_tag = crate::digest::hmac_sha256(
                crate::digest::process_key(),
                &[
                    b"zubio-etag-v1\0",
                    &metadata.dev().to_be_bytes(),
                    &metadata.ino().to_be_bytes(),
                ],
            );
            let opaque_id = u64::from_be_bytes([
                inode_tag[0],
                inode_tag[1],
                inode_tag[2],
                inode_tag[3],
                inode_tag[4],
                inode_tag[5],
                inode_tag[6],
                inode_tag[7],
            ]);
            let value: ETag = format!(
                "W/\"{}{:x}-{:x}-{:x}-{:x}\"",
                if negotiated || raw_markdown {
                    "md-"
                } else {
                    ""
                },
                metadata.len(),
                metadata.mtime(),
                metadata.mtime_nsec(),
                opaque_id
            )
            .parse()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            Some(value)
        };
        let now = SystemTime::now();
        let modified = metadata
            .modified()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            .min(now);
        let seconds = modified
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let modified = UNIX_EPOCH
            .checked_add(Duration::from_secs(seconds))
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        let last_modified = LastModified::from(modified);
        let mut output = HeaderMap::with_capacity(8);
        if self.representation.markdown_variants
            || self.representation.html_to_markdown
            || raw_markdown
        {
            output.insert(header::VARY, HeaderValue::from_static("Accept"));
        }
        if let Some(asset) = asset {
            output.append(header::VARY, HeaderValue::from_static("Accept-Encoding"));
            if let Some(coding) = asset.coding {
                output.insert(header::CONTENT_ENCODING, HeaderValue::from_static(coding));
            }
        }
        if let Some(etag) = &etag {
            output.typed_insert(etag.clone());
        }
        output.typed_insert(last_modified);
        if self.representation.cache_control {
            let mut cache = self.cache_control.clone();
            if asset.is_some_and(|a| a.immutable) {
                let base = cache
                    .to_str()
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                if base.split(',').map(str::trim).any(|s| {
                    s.strip_prefix("max-age=")
                        .is_some_and(|v| v.parse::<u64>().is_ok_and(|n| n > 0))
                }) && !base.split(',').map(str::trim).any(|s| {
                    ["no-store", "no-cache", "immutable"]
                        .iter()
                        .any(|d| s.eq_ignore_ascii_case(d))
                }) {
                    cache = HeaderValue::from_str(&format!("{base}, immutable"))
                        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                }
            }
            output.insert(header::CACHE_CONTROL, cache);
        }
        output.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        output.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        let content_type = if negotiated || raw_markdown {
            HeaderValue::from_static("text/markdown; charset=utf-8")
        } else {
            self.mime_header(selected)?
        };
        output.insert(header::CONTENT_TYPE, content_type);
        let condition = conditions(headers, etag.as_ref(), modified, now)?;
        if condition != StatusCode::OK {
            if condition != StatusCode::NOT_MODIFIED {
                output.remove(header::CONTENT_ENCODING);
                output.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
            }
            return Ok(Some(Representation {
                local_error: false,
                status: condition,
                headers: output,
                payload: Payload::Empty,
                close: false,
            }));
        }
        let length = metadata.len();
        let requested = if *method == Method::GET && range_allowed(headers, etag.as_ref()) {
            let mut values = headers.get_all(header::RANGE).iter();
            match (values.next(), values.next()) {
                (Some(value), None) => value
                    .to_str()
                    .ok()
                    .map_or(ByteRange::Ignore, |v| byte_range(v, length)),
                _ => ByteRange::Ignore,
            }
        } else {
            ByteRange::Ignore
        };
        let (status, offset, count) = match requested {
            ByteRange::Ignore => (StatusCode::OK, 0, length),
            ByteRange::Unsatisfiable => {
                output.remove(header::CONTENT_ENCODING);
                output.insert(
                    header::CONTENT_RANGE,
                    HeaderValue::from_str(&format!("bytes */{length}"))
                        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
                );
                output.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
                return Ok(Some(Representation {
                    local_error: false,
                    status: StatusCode::RANGE_NOT_SATISFIABLE,
                    headers: output,
                    payload: Payload::Empty,
                    close: false,
                }));
            }
            ByteRange::Slice { start, end } => {
                output.insert(
                    header::CONTENT_RANGE,
                    HeaderValue::from_str(&format!("bytes {start}-{end}/{length}"))
                        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
                );
                (
                    StatusCode::PARTIAL_CONTENT,
                    start,
                    end.checked_sub(start)
                        .and_then(|n| n.checked_add(1))
                        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?,
                )
            }
        };
        output.insert(header::CONTENT_LENGTH, HeaderValue::from(count));
        let payload = if *method == Method::HEAD || count == 0 {
            Payload::Empty
        } else if let Some(bytes) = inline_body
            && offset == 0
            && count == bytes.len() as u64
        {
            Payload::Bytes(bytes)
        } else {
            Payload::File {
                file,
                offset,
                length: count,
            }
        };
        Ok(Some(Representation {
            local_error: false,
            status,
            headers: output,
            close: false,
            payload,
        }))
    }

    async fn markdown(
        &self,
        target: &Target,
        owner: (&crate::config::Site, &str, &str),
        route: usize,
        well_known: &[String],
        selection: (&crate::negotiation::Accept, Arc<Semaphore>),
        access: ResourceAccess<'_>,
    ) -> Result<Option<Opened>, StatusCode> {
        let (accept, blocking) = selection;
        let path = self.relative_path(target)?;
        let slash = target.route_path.ends_with('/');
        let file_variant = (!slash)
            .then(|| markdown_path(&path))
            .flatten()
            .filter(|p| self.permitted_variant(p, owner, route, well_known, access))
            .map(|p| (p, accept.prefers_markdown(&self.mime(&path))));
        if !slash && file_variant.is_none() {
            return Ok(None);
        }
        let indexes: Vec<_> = if slash {
            self.index
                .iter()
                .map(|name| {
                    let original = path.join(name);
                    let allowed =
                        self.permitted_variant(&original, owner, route, well_known, access);
                    let variant = markdown_path(Path::new(name))
                        .filter(|p| {
                            allowed
                                && self.permitted_variant(
                                    &path.join(p),
                                    owner,
                                    route,
                                    well_known,
                                    access,
                                )
                        })
                        .map(|p| (p, accept.prefers_markdown(&self.mime(Path::new(name)))));
                    (name.clone(), variant)
                })
                .collect()
        } else {
            Vec::new()
        };
        let root = self.root.clone();
        let lease = blocking
            .try_acquire_owned()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        tokio::task::spawn_blocking(move || {
            let _lease = lease;
            let original = optional_open(&root, &path)?;
            if let Some((_, metadata)) = &original {
                if metadata.is_dir() {
                    if !slash {
                        return Ok(None);
                    }
                    for (name, variant) in indexes {
                        let indexed = path.join(name);
                        let original = optional_open(&root, &indexed)?;
                        if original.as_ref().is_some_and(|(_, m)| !m.is_file()) {
                            return Ok(original
                                .map(|(file, metadata)| (file, metadata, indexed, true, false)));
                        }
                        if let Some((variant, _)) =
                            variant.filter(|(_, preferred)| *preferred || original.is_none())
                        {
                            let selected = path.join(variant);
                            if let Some((file, metadata)) = optional_open(&root, &selected)? {
                                if !metadata.is_file() {
                                    return Err(io::Error::from(io::ErrorKind::PermissionDenied));
                                }
                                return Ok(Some((file, metadata, selected, true, true)));
                            }
                        }
                        // Preserve configured index precedence, including a denied index.
                        if let Some((file, metadata)) = original {
                            return Ok(Some((file, metadata, indexed, true, false)));
                        }
                    }
                    return Ok(None);
                }
                if !metadata.is_file() {
                    return Ok(
                        original.map(|(file, metadata)| (file, metadata, path, false, false))
                    );
                }
            }
            if let Some((selected, _)) =
                file_variant.filter(|(_, preferred)| *preferred || original.is_none())
                && let Some((file, metadata)) = optional_open(&root, &selected)?
            {
                if !metadata.is_file() {
                    return Err(io::Error::from(io::ErrorKind::PermissionDenied));
                }
                return Ok(Some((file, metadata, selected, false, true)));
            }
            Ok(original.map(|(file, metadata)| (file, metadata, path, false, false)))
        })
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .map_err(file_error)
    }

    /// Strip only a previously selected, validated URL component prefix. The
    /// filesystem still opens relative to its pinned descriptor with no symlinks.
    fn relative_path(&self, target: &Target) -> Result<PathBuf, StatusCode> {
        if let Some(fixed) = &self.fixed_file {
            return Ok(PathBuf::from(fixed));
        }
        let path = routing::collapse_slashes(target.file_path());
        let path = match &self.mount {
            Some(prefix) if routing::path_prefix(&path, prefix) => path
                .strip_prefix(prefix.as_str())
                .ok_or(StatusCode::FORBIDDEN)?,
            Some(_) => return Err(StatusCode::FORBIDDEN),
            None => &path,
        };
        Ok(PathBuf::from(path.trim_start_matches('/')))
    }

    fn permitted_variant(
        &self,
        path: &Path,
        owner: (&crate::config::Site, &str, &str),
        route: usize,
        well_known: &[String],
        access: ResourceAccess<'_>,
    ) -> bool {
        permitted_variant(&self.public_path(path), owner, route, well_known, access)
    }

    fn public_path(&self, path: &Path) -> String {
        match &self.mount {
            Some(prefix) => format!(
                "{}/{}",
                prefix.trim_end_matches('/'),
                path.to_string_lossy()
            ),
            None => format!("/{}", path.to_string_lossy()),
        }
    }

    fn lookup_mime_override(&self, ext: &str) -> Option<&HeaderValue> {
        if self.mime_headers.is_empty() && self.mime_table.is_none() {
            return None;
        }
        if ext.bytes().all(|b| !b.is_ascii_uppercase()) {
            self.mime_headers
                .get(ext)
                .or_else(|| self.mime_table.as_deref().and_then(|t| t.get(ext)))
        } else {
            let lower = ext.to_ascii_lowercase();
            self.mime_headers
                .get(&lower)
                .or_else(|| self.mime_table.as_deref().and_then(|t| t.get(&lower)))
        }
    }

    fn mime_header(&self, path: &Path) -> Result<HeaderValue, StatusCode> {
        if self.representation.mime_mode == crate::config::MimeMode::ApacheExtensions {
            if let Some(mime) = path.file_name().and_then(|s| s.to_str()).and_then(|s| {
                let (_, extensions) = s.split_once('.')?;
                extensions
                    .rsplit('.')
                    .find_map(|extension| self.lookup_mime_override(extension))
            }) {
                return Ok(mime.clone());
            }
            return Ok(self.default_type.clone());
        }
        if let Some(override_type) = path
            .extension()
            .and_then(|e| e.to_str())
            .and_then(|e| self.lookup_mime_override(e))
        {
            return Ok(override_type.clone());
        }
        if self.representation.mime_mode == crate::config::MimeMode::LastExtension {
            return Ok(self.default_type.clone());
        }
        let Some(raw) = mime_guess::from_path(path).first_raw() else {
            return Ok(self.default_type.clone());
        };
        if self.utf8_text && (raw.starts_with("text/") || raw == "application/javascript") {
            let static_utf8 = match raw {
                "text/html" => Some("text/html; charset=utf-8"),
                "text/plain" => Some("text/plain; charset=utf-8"),
                "text/css" => Some("text/css; charset=utf-8"),
                "text/javascript" => Some("text/javascript; charset=utf-8"),
                "application/javascript" => Some("application/javascript; charset=utf-8"),
                "text/markdown" => Some("text/markdown; charset=utf-8"),
                "text/xml" => Some("text/xml; charset=utf-8"),
                "text/csv" => Some("text/csv; charset=utf-8"),
                _ => None,
            };
            if let Some(value) = static_utf8 {
                return Ok(HeaderValue::from_static(value));
            }
            HeaderValue::from_str(&format!("{raw}; charset=utf-8"))
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
        } else {
            Ok(HeaderValue::from_static(raw))
        }
    }

    fn mime(&self, path: &Path) -> String {
        self.mime_header(path)
            .ok()
            .and_then(|v| v.to_str().ok().map(str::to_owned))
            .unwrap_or_else(|| self.representation.default_type.clone())
    }
}

fn is_protected_path(selected: &Path, well_known: &[String]) -> bool {
    let raw = selected.to_string_lossy();
    if well_known.is_empty() {
        // Without well-known exemptions, `routing::protected` trims leading '/'
        // anyway, so we can pass `raw` directly without allocating "/{raw}".
        return routing::protected(&raw, well_known);
    }
    if raw.starts_with(".well-known") {
        let mut prefixed = String::with_capacity(raw.len() + 1);
        prefixed.push('/');
        prefixed.push_str(&raw);
        return routing::protected(&prefixed, well_known);
    }
    routing::protected(&raw, well_known)
}

fn path_matches_controller(selected: &Path, controller: &str) -> bool {
    controller
        .strip_prefix('/')
        .is_some_and(|rest| selected.to_string_lossy() == rest)
}

type Opened = (std::fs::File, std::fs::Metadata, PathBuf, bool, bool);
fn optional_open(
    root: &ReadRoot,
    path: &Path,
) -> io::Result<Option<(std::fs::File, std::fs::Metadata)>> {
    match root.open(path) {
        Ok(file) => {
            let metadata = file.metadata()?;
            Ok(Some((file, metadata)))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}
fn markdown_path(path: &Path) -> Option<PathBuf> {
    path.extension()
        .and_then(|s| s.to_str())
        .filter(|s| s.eq_ignore_ascii_case("html") || s.eq_ignore_ascii_case("htm"))
        .map(|_| path.with_extension("md"))
}
fn permitted_variant(
    path: &str,
    owner: (&crate::config::Site, &str, &str),
    route: usize,
    well_known: &[String],
    access: ResourceAccess<'_>,
) -> bool {
    if routing::protected(path, well_known) || routing::script_source(path) {
        return false;
    }
    owns_resource(path, owner, route, access)
}

fn owns_resource(
    path: &str,
    owner: (&crate::config::Site, &str, &str),
    route: usize,
    access: ResourceAccess<'_>,
) -> bool {
    let (site, host, method) = owner;
    let raw = Target::from_file_path(path.to_owned());
    let uri = routing::canonical_proxy_path(&raw);
    routing::target(&uri).ok().is_some_and(|target| {
        if routing::guarded_url(&site.url_access, &target) {
            access.private_response.set(true);
        }
        routing::check_url_access(
            &site.url_access,
            &target,
            access.client_ip,
            access.forwarded_untrusted_private,
            access.peer,
            access.local,
        )
        .is_ok()
            && routing::select_target_for_method(site, &target, host, Some(method))
                .ok()
                .flatten()
                .map(|(index, _)| index)
                == Some(route)
    })
}

fn file_error(error: io::Error) -> StatusCode {
    if error.raw_os_error() == Some(rustix::io::Errno::NAMETOOLONG.raw_os_error()) {
        // The HTTP target may be within its configured budget while its path
        // is unrepresentable by the kernel. This must never dispatch to PHP.
        return StatusCode::NOT_FOUND;
    }
    match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::NotADirectory => StatusCode::NOT_FOUND,
        _ => StatusCode::FORBIDDEN,
    }
}

fn conditions(
    headers: &HeaderMap,
    etag: Option<&ETag>,
    modified: SystemTime,
    now: SystemTime,
) -> Result<StatusCode, StatusCode> {
    if let Some(condition) = headers
        .typed_try_get::<IfMatch>()
        .map_err(|_| StatusCode::BAD_REQUEST)?
    {
        if etag.map_or_else(
            || !condition.is_any(),
            |etag| !condition.precondition_passes(etag),
        ) {
            return Ok(StatusCode::PRECONDITION_FAILED);
        }
    } else if let Some(date) = header_date(headers, header::IF_UNMODIFIED_SINCE)
        && modified > date
    {
        return Ok(StatusCode::PRECONDITION_FAILED);
    }
    if let Some(condition) = headers
        .typed_try_get::<IfNoneMatch>()
        .map_err(|_| StatusCode::BAD_REQUEST)?
    {
        if etag.map_or_else(
            || condition == IfNoneMatch::any(),
            |etag| !condition.precondition_passes(etag),
        ) {
            return Ok(StatusCode::NOT_MODIFIED);
        }
    } else if let Some(date) = header_date(headers, header::IF_MODIFIED_SINCE)
        && date <= now
        && modified <= date
    {
        return Ok(StatusCode::NOT_MODIFIED);
    }
    Ok(StatusCode::OK)
}

fn header_date(headers: &HeaderMap, name: http::header::HeaderName) -> Option<SystemTime> {
    httpdate::parse_http_date(headers.get(name)?.to_str().ok()?).ok()
}

fn range_allowed(headers: &HeaderMap, etag: Option<&ETag>) -> bool {
    if !headers.contains_key(header::IF_RANGE) {
        return true;
    }
    // Metadata has no same-second mutation history. Timestamp age alone cannot
    // prove a strong origin validator, so date If-Range falls back to full 200.
    headers
        .typed_get::<IfRange>()
        .is_some_and(|condition| !condition.is_modified(etag, None))
}

#[derive(Debug, PartialEq, Eq)]
enum ByteRange {
    Ignore,
    Unsatisfiable,
    Slice { start: u64, end: u64 },
}

fn byte_range(value: &str, length: u64) -> ByteRange {
    let Some((unit, value)) = value.split_once('=') else {
        return ByteRange::Ignore;
    };
    if !unit.eq_ignore_ascii_case("bytes") || value.contains(',') {
        return ByteRange::Ignore;
    }
    let Some((first, last)) = value.trim().split_once('-') else {
        return ByteRange::Ignore;
    };
    let number = |s: &str| {
        if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
            s.parse::<u64>().ok()
        } else {
            None
        }
    };
    if first.is_empty() {
        let Some(suffix) = number(last) else {
            return ByteRange::Ignore;
        };
        if suffix == 0 || length == 0 {
            return ByteRange::Unsatisfiable;
        }
        return ByteRange::Slice {
            start: length.saturating_sub(suffix),
            end: length - 1,
        };
    }
    let Some(start) = number(first) else {
        return ByteRange::Ignore;
    };
    let end = if last.is_empty() {
        None
    } else {
        let Some(end) = number(last) else {
            return ByteRange::Ignore;
        };
        if end < start {
            return ByteRange::Ignore;
        }
        Some(end)
    };
    if start >= length {
        return ByteRange::Unsatisfiable;
    }
    ByteRange::Slice {
        start,
        end: end.map_or(length - 1, |end| end.min(length - 1)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges_are_bounded_and_checked() {
        assert_eq!(
            byte_range("bytes=2-5", 10),
            ByteRange::Slice { start: 2, end: 5 }
        );
        assert_eq!(
            byte_range("bytes=-3", 10),
            ByteRange::Slice { start: 7, end: 9 }
        );
        assert_eq!(
            byte_range("bytes=-100", 10),
            ByteRange::Slice { start: 0, end: 9 }
        );
        assert_eq!(
            byte_range("bytes=8-", 10),
            ByteRange::Slice { start: 8, end: 9 }
        );
        for value in ["bytes=10-", "bytes=-0"] {
            assert_eq!(byte_range(value, 10), ByteRange::Unsatisfiable);
        }
        assert_eq!(byte_range("bytes=0-1", 0), ByteRange::Unsatisfiable);
        for value in [
            "bytes=2-1",
            "bytes=+1-3",
            "bytes=1-2,4-5",
            "bytes=18446744073709551616-",
            "items=0-1",
        ] {
            assert_eq!(byte_range(value, 10), ByteRange::Ignore);
        }
    }
}
