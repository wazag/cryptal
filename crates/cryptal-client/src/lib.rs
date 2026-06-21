mod sse;
use sse::parse_sse_chunk;

pub use cryptal_proto::ServerEvent;
use cryptal_proto::{
    AccessTokenMintResponse, AssignRoleRequest, CreateEnvironmentRequest,
    CreateFolderImportRequest, CreateFolderRequest, CreateIdentityKindRequest,
    CreateIdentityRequest, CreateProjectRequest, CreateTagRequest, EnvironmentDto, FolderDto,
    FolderImportDto, IdentityDto, IdentityKindDto, IssueCredsRequest, LeaseListResponse,
    ListAccessTokensResponse, ListAuditEventsResponse, ListEnvironmentsResponse,
    ListFolderImportsResponse, ListFoldersResponse, ListIdentitiesResponse,
    ListIdentityKindsResponse, ListMembersResponse, ListProjectsResponse,
    ListSecretVersionsResponse, ListSecretsResponse, ListTagsResponse, MintTokenRequest,
    ProblemDetails, ProjectDto, ProviderConfigView, ProviderListResponse, PruneVersionsRequest,
    PruneVersionsResponse, PutProviderRequest, PutSecretRequest, RestoreVersionRequest,
    RoleAssignmentDto, RotateKmsResponse, RotateRootKeyRequest, RotateRootKeyResponse,
    RotationStatusResponse, SecretVersionWithValueDto, SecretWithValueDto, TagDto,
    UpdateEnvironmentRequest, UpdateFolderImportRequest, UpdateFolderRequest,
    UpdateIdentityRequest, UpdateProjectRequest, UpdateTagRequest,
};
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, body::Bytes};
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls_pki_types::pem::PemObject;
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use thiserror::Error;
use tokio::net::TcpStream;
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio_rustls::TlsConnector;
use url::Url;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("http: {0}")]
    Http(#[from] hyper::Error),
    #[error("serde: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("tls: {0}")]
    Tls(String),
    #[error("config: {0}")]
    Config(String),
    #[error("api error {status}: {title}{}", .detail.as_ref().map(|d| format!(" — {d}")).unwrap_or_default())]
    Api {
        status: u16,
        title: String,
        detail: Option<String>,
    },
}

pub type Result<T> = std::result::Result<T, ClientError>;

pub enum TlsTrust {
    PinnedCert(Vec<CertificateDer<'static>>),
    PinnedFingerprint([u8; 32]),
    SystemRoots,
}

#[derive(Clone)]
pub enum Client {
    Uds {
        socket_path: PathBuf,
    },
    Tcp {
        url: Url,
        token: String,
        rustls_config: Option<Arc<rustls::ClientConfig>>,
    },
}

impl Client {
    pub fn unix(socket_path: impl AsRef<Path>) -> Self {
        Self::Uds {
            socket_path: socket_path.as_ref().to_path_buf(),
        }
    }

    pub fn tcp(url: &str) -> TcpClientBuilder {
        TcpClientBuilder::new(url)
    }

    async fn raw(&self, method: Method, path: &str, body: Option<Vec<u8>>) -> Result<Vec<u8>> {
        match self {
            Client::Uds { socket_path } => {
                #[cfg(unix)]
                {
                    let stream = UnixStream::connect(socket_path).await?;
                    Self::send_over_io(
                        TokioIo::new(stream),
                        method,
                        "cryptal.local",
                        path,
                        body,
                        None,
                    )
                    .await
                }
                #[cfg(windows)]
                {
                    use tokio::net::windows::named_pipe::ClientOptions;
                    // ERROR_PIPE_BUSY (os error 231): the server has no free
                    // instances right now — the client should wait and retry.
                    // Per tokio docs, back off briefly and try again.
                    const ERROR_PIPE_BUSY: i32 = 231;
                    let pipe_name = socket_path.to_string_lossy();
                    let client = {
                        let mut retries = 0u32;
                        loop {
                            match ClientOptions::new().open(pipe_name.as_ref()) {
                                Ok(c) => break c,
                                Err(e)
                                    if e.raw_os_error() == Some(ERROR_PIPE_BUSY)
                                        && retries < 10 =>
                                {
                                    retries += 1;
                                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                                }
                                Err(e) => return Err(ClientError::Io(e)),
                            }
                        }
                    };
                    Self::send_over_io(
                        TokioIo::new(client),
                        method,
                        "cryptal.local",
                        path,
                        body,
                        None,
                    )
                    .await
                }
                #[cfg(not(any(unix, windows)))]
                {
                    let _ = (socket_path, method, path, body);
                    Err(ClientError::Io(std::io::Error::other(
                        "UDS/named-pipe transport not supported on this platform",
                    )))
                }
            }
            Client::Tcp {
                url,
                token,
                rustls_config,
            } => {
                let host = url
                    .host_str()
                    .ok_or_else(|| ClientError::Config("TCP url missing host".into()))?;
                let port = url.port_or_known_default().unwrap_or(443);
                let addr = format!("{host}:{port}");
                let tcp = TcpStream::connect(&addr).await?;
                match rustls_config {
                    Some(cfg) => {
                        let connector = TlsConnector::from(cfg.clone());
                        let server_name = ServerName::try_from(host.to_string())
                            .map_err(|e| ClientError::Tls(format!("invalid SNI: {e}")))?;
                        let tls = connector
                            .connect(server_name, tcp)
                            .await
                            .map_err(|e| ClientError::Tls(e.to_string()))?;
                        Self::send_over_io(
                            TokioIo::new(tls),
                            method,
                            host,
                            path,
                            body,
                            Some(token.as_str()),
                        )
                        .await
                    }
                    None => {
                        Self::send_over_io(
                            TokioIo::new(tcp),
                            method,
                            host,
                            path,
                            body,
                            Some(token.as_str()),
                        )
                        .await
                    }
                }
            }
        }
    }

    async fn send_over_io<S>(
        io: S,
        method: Method,
        host: &str,
        path: &str,
        body: Option<Vec<u8>>,
        token: Option<&str>,
    ) -> Result<Vec<u8>>
    where
        S: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    {
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake::<_, Full<Bytes>>(io).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let body_bytes = body.unwrap_or_default();
        let mut builder = Request::builder()
            .method(method)
            .uri(path)
            .header("host", host)
            .header("content-type", "application/json");
        if let Some(t) = token {
            builder = builder.header("authorization", format!("Bearer {t}"));
        }
        let req = builder
            .body(Full::new(Bytes::from(body_bytes)))
            .expect("valid request");

        let res = sender.send_request(req).await?;
        let status = res.status();
        let full = res.into_body().collect().await?.to_bytes();
        if status.is_success() {
            return Ok(full.to_vec());
        }
        let problem: ProblemDetails = serde_json::from_slice(&full).unwrap_or(ProblemDetails {
            type_: "/errors/unknown".into(),
            title: status.canonical_reason().unwrap_or("Unknown").into(),
            status: status.as_u16(),
            detail: None,
            instance: None,
        });
        Err(ClientError::Api {
            status: problem.status,
            title: problem.title,
            detail: problem.detail,
        })
    }

    async fn send_json<B: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: &B,
    ) -> Result<R> {
        let bytes = serde_json::to_vec(body)?;
        let raw = self.raw(method, path, Some(bytes)).await?;
        Ok(serde_json::from_slice(&raw)?)
    }

    async fn send_empty<R: DeserializeOwned>(&self, method: Method, path: &str) -> Result<R> {
        let raw = self.raw(method, path, None).await?;
        Ok(serde_json::from_slice(&raw)?)
    }

    async fn send_empty_allow_empty<R: DeserializeOwned + Default>(
        &self,
        method: Method,
        path: &str,
    ) -> Result<R> {
        let raw = self.raw(method, path, None).await?;
        if raw.is_empty() {
            return Ok(R::default());
        }
        Ok(serde_json::from_slice(&raw)?)
    }

    pub async fn create_project(&self, slug: &str, name: &str) -> Result<ProjectDto> {
        self.send_json(
            Method::POST,
            "/v1/projects",
            &CreateProjectRequest {
                slug: slug.into(),
                name: name.into(),
            },
        )
        .await
    }

    pub async fn get_project(&self, slug: &str) -> Result<ProjectDto> {
        self.send_empty(Method::GET, &format!("/v1/projects/{slug}"))
            .await
    }

    pub async fn list_projects(&self) -> Result<ListProjectsResponse> {
        self.send_empty(Method::GET, "/v1/projects").await
    }

    pub async fn update_project(&self, slug: &str, new_name: Option<&str>) -> Result<ProjectDto> {
        self.send_json(
            Method::PATCH,
            &format!("/v1/projects/{slug}"),
            &UpdateProjectRequest {
                name: new_name.map(|s| s.to_string()),
            },
        )
        .await
    }

    pub async fn delete_project(&self, slug: &str) -> Result<()> {
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(Method::DELETE, &format!("/v1/projects/{slug}"))
            .await?;
        Ok(())
    }
}

pub struct TcpClientBuilder {
    url: String,
    token: Option<String>,
    trust: Option<TlsTrust>,
}

impl TcpClientBuilder {
    pub fn new(url: &str) -> Self {
        Self {
            url: url.to_string(),
            token: None,
            trust: None,
        }
    }

    pub fn token(mut self, plaintext: &str) -> Self {
        self.token = Some(plaintext.to_string());
        self
    }

    pub fn trust_cert_file(mut self, path: impl AsRef<Path>) -> Result<Self> {
        let pem = fs::read_to_string(path.as_ref())?;
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem.as_bytes())
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| ClientError::Tls(format!("parse cert PEM: {e}")))?;
        self.trust = Some(TlsTrust::PinnedCert(certs));
        Ok(self)
    }

    pub fn trust_fingerprint_sha256(mut self, fp: [u8; 32]) -> Self {
        self.trust = Some(TlsTrust::PinnedFingerprint(fp));
        self
    }

    pub fn trust_system_roots(mut self) -> Self {
        self.trust = Some(TlsTrust::SystemRoots);
        self
    }

    pub fn build(self) -> Result<Client> {
        let url =
            Url::parse(&self.url).map_err(|e| ClientError::Config(format!("invalid URL: {e}")))?;
        let scheme = url.scheme();
        if scheme != "https" && scheme != "http" {
            return Err(ClientError::Config(format!(
                "URL scheme must be http or https: {}",
                self.url
            )));
        }
        let token = self
            .token
            .ok_or_else(|| ClientError::Config("token required for TCP client".into()))?;
        let rustls_config = match (scheme, self.trust) {
            ("https", Some(trust)) => Some(Arc::new(build_client_config(trust)?)),
            ("https", None) => {
                return Err(ClientError::Config(
                    "a trust mode is required for https".into(),
                ));
            }
            ("http", None) => None,
            ("http", Some(_)) => {
                return Err(ClientError::Config("trust mode set on http:// URL".into()));
            }
            _ => unreachable!("scheme validated above"),
        };
        Ok(Client::Tcp {
            url,
            token,
            rustls_config,
        })
    }
}

fn build_client_config(trust: TlsTrust) -> Result<rustls::ClientConfig> {
    // Idempotent provider install — first call wins.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    match trust {
        TlsTrust::SystemRoots => {
            let mut roots = rustls::RootCertStore::empty();
            let result = rustls_native_certs::load_native_certs();
            for e in &result.errors {
                tracing::warn!("native cert load error (ignored): {e:?}");
            }
            for c in result.certs {
                let _ = roots.add(c);
            }
            Ok(rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth())
        }
        TlsTrust::PinnedCert(certs) => {
            let mut roots = rustls::RootCertStore::empty();
            for c in certs {
                roots
                    .add(c)
                    .map_err(|e| ClientError::Tls(format!("add pinned cert: {e}")))?;
            }
            Ok(rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth())
        }
        TlsTrust::PinnedFingerprint(fp) => Ok(rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(FingerprintVerifier(fp)))
            .with_no_client_auth()),
    }
}

#[derive(Debug)]
struct FingerprintVerifier([u8; 32]);

impl rustls::client::danger::ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let mut hasher = Sha256::new();
        hasher.update(end_entity.as_ref());
        let got: [u8; 32] = hasher.finalize().into();
        if got == self.0 {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "server cert fingerprint mismatch".into(),
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

impl Client {
    // ---- Environments ----
    pub async fn create_environment(
        &self,
        project: &str,
        slug: &str,
        name: &str,
        position: Option<i64>,
    ) -> Result<EnvironmentDto> {
        self.send_json(
            Method::POST,
            &format!("/v1/projects/{project}/environments"),
            &CreateEnvironmentRequest {
                slug: slug.into(),
                name: name.into(),
                position,
            },
        )
        .await
    }

    pub async fn get_environment(&self, project: &str, env: &str) -> Result<EnvironmentDto> {
        self.send_empty(
            Method::GET,
            &format!("/v1/projects/{project}/environments/{env}"),
        )
        .await
    }

    pub async fn list_environments(&self, project: &str) -> Result<ListEnvironmentsResponse> {
        self.send_empty(Method::GET, &format!("/v1/projects/{project}/environments"))
            .await
    }

    pub async fn update_environment(
        &self,
        project: &str,
        env: &str,
        new_name: Option<&str>,
        new_position: Option<i64>,
    ) -> Result<EnvironmentDto> {
        self.send_json(
            Method::PATCH,
            &format!("/v1/projects/{project}/environments/{env}"),
            &UpdateEnvironmentRequest {
                name: new_name.map(|s| s.to_string()),
                position: new_position,
            },
        )
        .await
    }

    pub async fn delete_environment(&self, project: &str, env: &str) -> Result<()> {
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(
                Method::DELETE,
                &format!("/v1/projects/{project}/environments/{env}"),
            )
            .await?;
        Ok(())
    }

    // ---- Folders ----
    pub async fn create_folder(
        &self,
        project: &str,
        env: &str,
        parent_path: &str,
        name: &str,
    ) -> Result<FolderDto> {
        self.send_json(
            Method::POST,
            &format!("/v1/projects/{project}/environments/{env}/folders"),
            &CreateFolderRequest {
                parent_path: parent_path.into(),
                name: name.into(),
            },
        )
        .await
    }

    pub async fn list_folders(
        &self,
        project: &str,
        env: &str,
        path: &str,
    ) -> Result<ListFoldersResponse> {
        let escaped = urlencoding::encode(path);
        self.send_empty(
            Method::GET,
            &format!("/v1/projects/{project}/environments/{env}/folders?path={escaped}"),
        )
        .await
    }

    pub async fn update_folder(
        &self,
        project: &str,
        env: &str,
        path: &str,
        new_name: Option<&str>,
        new_parent_path: Option<&str>,
    ) -> Result<FolderDto> {
        self.send_json(
            Method::PATCH,
            &format!("/v1/projects/{project}/environments/{env}/folders"),
            &UpdateFolderRequest {
                path: path.into(),
                new_name: new_name.map(|s| s.to_string()),
                new_parent_path: new_parent_path.map(|s| s.to_string()),
            },
        )
        .await
    }

    pub async fn delete_folder(&self, project: &str, env: &str, path: &str) -> Result<()> {
        let escaped = urlencoding::encode(path);
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(
                Method::DELETE,
                &format!("/v1/projects/{project}/environments/{env}/folders?path={escaped}"),
            )
            .await?;
        Ok(())
    }

    // ---- Secrets ----
    pub async fn put_secret(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        value: &str,
        comment: Option<&str>,
    ) -> Result<SecretWithValueDto> {
        self.send_json(
            Method::PUT,
            &format!("/v1/projects/{project}/environments/{env}/secrets"),
            &PutSecretRequest {
                path: path.into(),
                name: name.into(),
                value: value.into(),
                comment: comment.map(|s| s.to_string()),
            },
        )
        .await
    }

    pub async fn get_secret(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        include_tags: bool,
        include_imports: bool,
    ) -> Result<SecretWithValueDto> {
        let escaped = urlencoding::encode(path);
        self.send_empty(
            Method::GET,
            &format!(
                "/v1/projects/{project}/environments/{env}/secrets/{name}?path={escaped}&include_tags={include_tags}&include_imports={include_imports}"
            ),
        )
        .await
    }

    pub async fn list_secrets(
        &self,
        project: &str,
        env: &str,
        path: &str,
        recursive: bool,
        include_tags: bool,
        tags: &[String],
        include_imports: bool,
    ) -> Result<ListSecretsResponse> {
        let escaped = urlencoding::encode(path);
        let mut url = format!(
            "/v1/projects/{project}/environments/{env}/secrets?path={escaped}&recursive={recursive}&include_tags={include_tags}&include_imports={include_imports}"
        );
        for tag in tags {
            url.push_str(&format!("&tag={}", urlencoding::encode(tag)));
        }
        self.send_empty(Method::GET, &url).await
    }

    pub async fn delete_secret(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> Result<()> {
        let escaped = urlencoding::encode(path);
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(
                Method::DELETE,
                &format!("/v1/projects/{project}/environments/{env}/secrets/{name}?path={escaped}"),
            )
            .await?;
        Ok(())
    }

    pub async fn list_versions_for_secret(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> Result<ListSecretVersionsResponse> {
        let escaped = urlencoding::encode(path);
        self.send_empty(
            Method::GET,
            &format!(
                "/v1/projects/{project}/environments/{env}/secrets/{name}/versions?path={escaped}"
            ),
        )
        .await
    }

    pub async fn get_secret_version(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        version: i64,
    ) -> Result<SecretVersionWithValueDto> {
        let escaped = urlencoding::encode(path);
        self.send_empty(
            Method::GET,
            &format!(
                "/v1/projects/{project}/environments/{env}/secrets/{name}/versions/{version}?path={escaped}"
            ),
        )
        .await
    }

    pub async fn restore_secret_version(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        version: i64,
        comment: Option<&str>,
    ) -> Result<SecretWithValueDto> {
        let escaped = urlencoding::encode(path);
        self.send_json(
            Method::POST,
            &format!(
                "/v1/projects/{project}/environments/{env}/secrets/{name}/restore?path={escaped}"
            ),
            &RestoreVersionRequest {
                version,
                comment: comment.map(|s| s.to_string()),
            },
        )
        .await
    }

    pub async fn prune_versions(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        keep_last: i64,
        older_than: Option<i64>,
    ) -> Result<PruneVersionsResponse> {
        let escaped = urlencoding::encode(path);
        self.send_json(
            Method::POST,
            &format!(
                "/v1/projects/{project}/environments/{env}/secrets/{name}/versions/prune?path={escaped}"
            ),
            &PruneVersionsRequest { keep_last, older_than },
        )
        .await
    }

    // ---- Personal Secrets ----
    pub async fn put_personal_secret(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        value: &str,
        comment: Option<&str>,
    ) -> Result<SecretWithValueDto> {
        self.send_json(
            Method::PUT,
            &format!("/v1/projects/{project}/environments/{env}/personal-secrets"),
            &PutSecretRequest {
                path: path.into(),
                name: name.into(),
                value: value.into(),
                comment: comment.map(|s| s.to_string()),
            },
        )
        .await
    }

    pub async fn get_personal_secret(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> Result<SecretWithValueDto> {
        let escaped = urlencoding::encode(path);
        self.send_empty(
            Method::GET,
            &format!(
                "/v1/projects/{project}/environments/{env}/personal-secrets/{name}?path={escaped}"
            ),
        )
        .await
    }

    pub async fn list_personal_secrets(
        &self,
        project: &str,
        env: &str,
        path: &str,
    ) -> Result<ListSecretsResponse> {
        let escaped = urlencoding::encode(path);
        self.send_empty(
            Method::GET,
            &format!("/v1/projects/{project}/environments/{env}/personal-secrets?path={escaped}"),
        )
        .await
    }

    pub async fn delete_personal_secret(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> Result<()> {
        let escaped = urlencoding::encode(path);
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(
                Method::DELETE,
                &format!(
                    "/v1/projects/{project}/environments/{env}/personal-secrets/{name}?path={escaped}"
                ),
            )
            .await?;
        Ok(())
    }

    pub async fn restore_personal_version(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        version: i64,
        comment: Option<&str>,
    ) -> Result<SecretWithValueDto> {
        let escaped = urlencoding::encode(path);
        self.send_json(
            Method::POST,
            &format!(
                "/v1/projects/{project}/environments/{env}/personal-secrets/{name}/restore?path={escaped}"
            ),
            &RestoreVersionRequest {
                version,
                comment: comment.map(|s| s.to_string()),
            },
        )
        .await
    }

    /// Resolved read: personal-shadows-shared for the authenticated identity.
    pub async fn get_secret_resolved(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> Result<SecretWithValueDto> {
        let escaped = urlencoding::encode(path);
        self.send_empty(
            Method::GET,
            &format!(
                "/v1/projects/{project}/environments/{env}/secrets/{name}?path={escaped}&resolve=true"
            ),
        )
        .await
    }

    /// Resolved read with import walk: personal-shadows-shared composed through imports.
    /// Equivalent to `?resolve=true&include_imports=true`.
    pub async fn get_secret_resolved_through_imports(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> Result<SecretWithValueDto> {
        let escaped = urlencoding::encode(path);
        self.send_empty(
            Method::GET,
            &format!(
                "/v1/projects/{project}/environments/{env}/secrets/{name}?path={escaped}&resolve=true&include_imports=true"
            ),
        )
        .await
    }

    pub async fn get_secret_expanded(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        resolve: bool,
    ) -> Result<SecretWithValueDto> {
        let escaped = urlencoding::encode(path);
        self.send_empty(
            Method::GET,
            &format!(
                "/v1/projects/{project}/environments/{env}/secrets/{name}?path={escaped}&expand=true&resolve={resolve}"
            ),
        )
        .await
    }

    // ---- Tags ----
    pub async fn create_tag(
        &self,
        project: &str,
        slug: &str,
        color: Option<&str>,
    ) -> Result<TagDto> {
        self.send_json(
            Method::POST,
            &format!("/v1/projects/{project}/tags"),
            &CreateTagRequest {
                slug: slug.into(),
                color: color.map(|s| s.to_string()),
            },
        )
        .await
    }

    pub async fn get_tag(&self, project: &str, slug: &str) -> Result<TagDto> {
        self.send_empty(Method::GET, &format!("/v1/projects/{project}/tags/{slug}"))
            .await
    }

    pub async fn list_tags(&self, project: &str) -> Result<ListTagsResponse> {
        self.send_empty(Method::GET, &format!("/v1/projects/{project}/tags"))
            .await
    }

    pub async fn update_tag(
        &self,
        project: &str,
        slug: &str,
        new_slug: Option<&str>,
        new_color: Option<&str>,
    ) -> Result<TagDto> {
        self.send_json(
            Method::PATCH,
            &format!("/v1/projects/{project}/tags/{slug}"),
            &UpdateTagRequest {
                new_slug: new_slug.map(|s| s.to_string()),
                new_color: new_color.map(|s| s.to_string()),
            },
        )
        .await
    }

    pub async fn delete_tag(&self, project: &str, slug: &str) -> Result<()> {
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(
                Method::DELETE,
                &format!("/v1/projects/{project}/tags/{slug}"),
            )
            .await?;
        Ok(())
    }

    pub async fn attach_tag(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        tag: &str,
    ) -> Result<()> {
        let escaped = urlencoding::encode(path);
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(
                Method::PUT,
                &format!(
                    "/v1/projects/{project}/environments/{env}/secrets/{name}/tags/{tag}?path={escaped}"
                ),
            )
            .await?;
        Ok(())
    }

    pub async fn detach_tag(
        &self,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        tag: &str,
    ) -> Result<()> {
        let escaped = urlencoding::encode(path);
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(
                Method::DELETE,
                &format!(
                    "/v1/projects/{project}/environments/{env}/secrets/{name}/tags/{tag}?path={escaped}"
                ),
            )
            .await?;
        Ok(())
    }

    // ---- Folder Imports ----
    pub async fn create_folder_import(
        &self,
        project: &str,
        env: &str,
        parent_path: &str,
        source_env: &str,
        source_path: &str,
        recursive: bool,
        position: Option<i64>,
    ) -> Result<FolderImportDto> {
        let escaped = urlencoding::encode(parent_path);
        self.send_json(
            Method::POST,
            &format!("/v1/projects/{project}/environments/{env}/folders/imports?path={escaped}"),
            &CreateFolderImportRequest {
                source_env: source_env.into(),
                source_path: source_path.into(),
                source_recursive: recursive,
                position,
            },
        )
        .await
    }

    pub async fn list_folder_imports(
        &self,
        project: &str,
        env: &str,
        parent_path: &str,
    ) -> Result<ListFolderImportsResponse> {
        let escaped = urlencoding::encode(parent_path);
        self.send_empty(
            Method::GET,
            &format!("/v1/projects/{project}/environments/{env}/folders/imports?path={escaped}"),
        )
        .await
    }

    pub async fn update_folder_import(
        &self,
        project: &str,
        env: &str,
        import_id: &str,
        new_source_env: Option<&str>,
        new_source_path: Option<&str>,
        new_recursive: Option<bool>,
        new_position: Option<i64>,
    ) -> Result<FolderImportDto> {
        self.send_json(
            Method::PATCH,
            &format!("/v1/projects/{project}/environments/{env}/folders/imports/{import_id}"),
            &UpdateFolderImportRequest {
                new_source_env: new_source_env.map(|s| s.to_string()),
                new_source_path: new_source_path.map(|s| s.to_string()),
                new_recursive,
                new_position,
            },
        )
        .await
    }

    pub async fn delete_folder_import(
        &self,
        project: &str,
        env: &str,
        import_id: &str,
    ) -> Result<()> {
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(
                Method::DELETE,
                &format!("/v1/projects/{project}/environments/{env}/folders/imports/{import_id}"),
            )
            .await?;
        Ok(())
    }
}

impl Client {
    // ---- Identity kinds ----
    pub async fn create_identity_kind(
        &self,
        slug: &str,
        description: Option<&str>,
    ) -> Result<IdentityKindDto> {
        self.send_json(
            Method::POST,
            "/v1/identity-kinds",
            &CreateIdentityKindRequest {
                slug: slug.into(),
                description: description.map(|s| s.to_string()),
            },
        )
        .await
    }

    pub async fn list_identity_kinds(&self) -> Result<ListIdentityKindsResponse> {
        self.send_empty(Method::GET, "/v1/identity-kinds").await
    }

    pub async fn delete_identity_kind(&self, slug: &str) -> Result<()> {
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(Method::DELETE, &format!("/v1/identity-kinds/{slug}"))
            .await?;
        Ok(())
    }

    // ---- Identities ----
    pub async fn create_identity(&self, name: &str, kind: &str) -> Result<IdentityDto> {
        self.send_json(
            Method::POST,
            "/v1/identities",
            &CreateIdentityRequest {
                name: name.into(),
                kind: kind.into(),
            },
        )
        .await
    }

    pub async fn get_identity(&self, id: &str) -> Result<IdentityDto> {
        self.send_empty(Method::GET, &format!("/v1/identities/{id}"))
            .await
    }

    pub async fn list_identities(&self) -> Result<ListIdentitiesResponse> {
        self.send_empty(Method::GET, "/v1/identities").await
    }

    pub async fn update_identity(
        &self,
        id: &str,
        new_name: Option<&str>,
        new_kind: Option<&str>,
    ) -> Result<IdentityDto> {
        self.send_json(
            Method::PATCH,
            &format!("/v1/identities/{id}"),
            &UpdateIdentityRequest {
                name: new_name.map(|s| s.to_string()),
                kind: new_kind.map(|s| s.to_string()),
            },
        )
        .await
    }

    pub async fn delete_identity(&self, id: &str) -> Result<()> {
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(Method::DELETE, &format!("/v1/identities/{id}"))
            .await?;
        Ok(())
    }

    // ---- Access tokens ----
    pub async fn mint_token(
        &self,
        identity_id: &str,
        scope: &[String],
        expires_at: Option<i64>,
    ) -> Result<AccessTokenMintResponse> {
        self.send_json(
            Method::POST,
            &format!("/v1/identities/{identity_id}/tokens"),
            &MintTokenRequest {
                scope: scope.to_vec(),
                expires_at,
            },
        )
        .await
    }

    pub async fn list_tokens(&self, identity_id: &str) -> Result<ListAccessTokensResponse> {
        self.send_empty(Method::GET, &format!("/v1/identities/{identity_id}/tokens"))
            .await
    }

    pub async fn revoke_token(&self, token_id: &str) -> Result<()> {
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(Method::DELETE, &format!("/v1/tokens/{token_id}"))
            .await?;
        Ok(())
    }

    pub async fn list_audit_events(
        &self,
        project: Option<&str>,
        actor: Option<&str>,
        action: Option<&str>,
        since: Option<i64>,
        until: Option<i64>,
        limit: Option<i64>,
        offset: Option<i64>,
    ) -> Result<ListAuditEventsResponse> {
        let mut params: Vec<String> = Vec::new();
        if let Some(v) = project {
            params.push(format!("project={}", urlencoding::encode(v)));
        }
        if let Some(v) = actor {
            params.push(format!("actor={}", urlencoding::encode(v)));
        }
        if let Some(v) = action {
            params.push(format!("action={}", urlencoding::encode(v)));
        }
        if let Some(v) = since {
            params.push(format!("since={v}"));
        }
        if let Some(v) = until {
            params.push(format!("until={v}"));
        }
        if let Some(v) = limit {
            params.push(format!("limit={v}"));
        }
        if let Some(v) = offset {
            params.push(format!("offset={v}"));
        }
        let url = if params.is_empty() {
            "/v1/audit".to_string()
        } else {
            format!("/v1/audit?{}", params.join("&"))
        };
        self.send_empty(Method::GET, &url).await
    }
}

impl Client {
    // ---- Members (RBAC role assignments) ----

    /// Assign a role to an identity.
    ///
    /// - `project = None` → instance scope.
    /// - `project = Some(slug)` → project scope.
    pub async fn assign_member(
        &self,
        project: Option<&str>,
        identity_id: &str,
        role: &str,
    ) -> Result<RoleAssignmentDto> {
        let path = match project {
            Some(p) => format!("/v1/projects/{}/members", urlencoding::encode(p)),
            None => "/v1/members".to_string(),
        };
        self.send_json(
            Method::POST,
            &path,
            &AssignRoleRequest {
                identity_id: identity_id.to_string(),
                role: role.to_string(),
            },
        )
        .await
    }

    /// List role assignments.
    ///
    /// - `project = None` → instance-scope assignments only.
    /// - `project = Some(slug)` → project-scope assignments.
    pub async fn list_members(&self, project: Option<&str>) -> Result<ListMembersResponse> {
        let path = match project {
            Some(p) => format!("/v1/projects/{}/members", urlencoding::encode(p)),
            None => "/v1/members".to_string(),
        };
        self.send_empty(Method::GET, &path).await
    }

    /// Remove role assignment(s) for an identity.
    ///
    /// - `project = None` → instance scope.
    /// - `role = None` → remove all roles in that scope.
    pub async fn remove_member(
        &self,
        project: Option<&str>,
        identity_id: &str,
        role: Option<&str>,
    ) -> Result<()> {
        let encoded_id = urlencoding::encode(identity_id);
        let base = match project {
            Some(p) => format!(
                "/v1/projects/{}/members/{}",
                urlencoding::encode(p),
                encoded_id
            ),
            None => format!("/v1/members/{}", encoded_id),
        };
        let path = if let Some(r) = role {
            format!("{}?role={}", base, urlencoding::encode(r))
        } else {
            base
        };
        let _resp: serde_json::Value = self.send_empty_allow_empty(Method::DELETE, &path).await?;
        Ok(())
    }

    // ---- Key rotation (admin) ----

    /// Rotate the KMS key (re-wraps all project DEKs under a fresh KMS key).
    ///
    /// Requires `admin:*:write` on TCP (owner role or `*:*:*` token scope).
    /// Always allowed on UDS (trusted local connection).
    pub async fn rotate_kms_key(&self) -> Result<RotateKmsResponse> {
        self.send_empty(Method::POST, "/v1/admin/rotate-kms-key")
            .await
    }

    /// Rotate the root key.
    ///
    /// `new_root_key`: optional base64-encoded 32-byte key. If `None`, the
    /// daemon generates a fresh random key.
    ///
    /// When the daemon was started with `CRYPTAL_ROOT_KEY` (env-backed), it
    /// cannot persist the new key to disk. In that case
    /// `RotateRootKeyResponse::persisted` is `false` and
    /// `RotateRootKeyResponse::new_root_key` contains the new key — the
    /// operator must save it and restart.
    ///
    /// Requires `admin:*:write` on TCP (owner role or `*:*:*` token scope).
    /// Always allowed on UDS (trusted local connection).
    pub async fn rotate_root_key(
        &self,
        new_root_key: Option<&str>,
    ) -> Result<RotateRootKeyResponse> {
        self.send_json(
            Method::POST,
            "/v1/admin/rotate-root-key",
            &RotateRootKeyRequest {
                new_root_key: new_root_key.map(|s| s.to_string()),
            },
        )
        .await
    }

    /// Query rotation status for KMS and root keys.
    ///
    /// Requires `admin:*:read` on TCP (owner role or `*:*:*` token scope).
    /// Always allowed on UDS (trusted local connection).
    pub async fn rotation_status(&self) -> Result<RotationStatusResponse> {
        self.send_empty(Method::GET, "/v1/admin/rotation-status")
            .await
    }
}

impl Client {
    // ---- Dynamic secrets ----

    /// Create or update a dynamic secrets provider config.
    ///
    /// Requires `dynamic-secrets:*:write` (admin or owner).
    pub async fn dynamic_put_provider(
        &self,
        project: &str,
        name: &str,
        kind: &str,
        default_ttl_secs: i64,
        dsn: &str,
        creation_sql: Option<&str>,
        revocation_sql: Option<&str>,
    ) -> Result<ProviderConfigView> {
        self.send_json(
            Method::PUT,
            &format!("/v1/projects/{project}/dynamic-secrets/providers/{name}"),
            &PutProviderRequest {
                kind: kind.to_string(),
                default_ttl_secs,
                dsn: dsn.to_string(),
                creation_sql: creation_sql.map(|s| s.to_string()),
                revocation_sql: revocation_sql.map(|s| s.to_string()),
            },
        )
        .await
    }

    /// List dynamic secrets provider configs for a project.
    ///
    /// Requires `dynamic-secrets:*:read` (member, viewer, admin, or owner).
    pub async fn dynamic_list_providers(&self, project: &str) -> Result<ProviderListResponse> {
        self.send_empty(
            Method::GET,
            &format!("/v1/projects/{project}/dynamic-secrets/providers"),
        )
        .await
    }

    /// Delete a dynamic secrets provider config.
    ///
    /// Requires `dynamic-secrets:*:delete` (admin or owner).
    pub async fn dynamic_delete_provider(&self, project: &str, name: &str) -> Result<()> {
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(
                Method::DELETE,
                &format!("/v1/projects/{project}/dynamic-secrets/providers/{name}"),
            )
            .await?;
        Ok(())
    }

    /// List leases for a project.
    ///
    /// `all = true` includes revoked leases.
    ///
    /// Requires `dynamic-secrets:*:read`.
    pub async fn dynamic_list_leases(&self, project: &str, all: bool) -> Result<LeaseListResponse> {
        let path = if all {
            format!("/v1/projects/{project}/dynamic-secrets/leases?all=true")
        } else {
            format!("/v1/projects/{project}/dynamic-secrets/leases")
        };
        self.send_empty(Method::GET, &path).await
    }

    /// Revoke a lease by id.
    ///
    /// Requires `dynamic-secrets:*:write`.
    pub async fn dynamic_revoke_lease(&self, project: &str, lease_id: &str) -> Result<()> {
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(
                Method::POST,
                &format!("/v1/projects/{project}/dynamic-secrets/leases/{lease_id}/revoke"),
            )
            .await?;
        Ok(())
    }

    /// Issue credentials via a dynamic secrets provider.
    ///
    /// Requires `dynamic-secrets:*:write`. Note: this calls the upstream
    /// provider; if the provider DSN is unreachable the server returns 502.
    pub async fn dynamic_issue_creds(
        &self,
        project: &str,
        provider_name: &str,
        ttl_secs: Option<i64>,
    ) -> Result<cryptal_proto::IssuedCredsResponse> {
        self.send_json(
            Method::POST,
            &format!("/v1/projects/{project}/dynamic-secrets/providers/{provider_name}/creds"),
            &IssueCredsRequest { ttl_secs },
        )
        .await
    }
}

impl Client {
    // ---- SSE event stream ----

    /// Subscribe to the SSE event stream at `GET /v1/events`.
    ///
    /// Returns a stream of `ServerEvent` items. Transport/parse errors are
    /// surfaced as `Err(ClientError)` items; a single decode error does **not**
    /// terminate the stream. The stream ends when the server closes the
    /// connection.
    pub async fn subscribe_events(
        &self,
    ) -> Result<impl futures_core::Stream<Item = Result<ServerEvent>> + Send + use<>> {
        use http_body_util::BodyExt;
        use hyper::body::Incoming;
        use tokio_stream::wrappers::ReceiverStream;

        let (tx, rx) = tokio::sync::mpsc::channel::<Result<ServerEvent>>(64);

        /// Open an HTTP/1.1 connection over `io`, send `GET /v1/events`, and
        /// return the streaming response body.
        ///
        /// Returns `Err(ClientError::Api { .. })` if the server responds with a
        /// non-2xx status (e.g. 401 Unauthorized), mirroring the pattern used
        /// by `send_over_io` / `raw()`.
        async fn open_sse_connection<S>(io: S, host: &str, token: Option<&str>) -> Result<Incoming>
        where
            S: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
        {
            let (mut sender, conn) =
                hyper::client::conn::http1::handshake::<_, http_body_util::Empty<bytes::Bytes>>(io)
                    .await?;
            tokio::spawn(async move {
                let _ = conn.await;
            });

            let mut builder = Request::builder()
                .method(Method::GET)
                .uri("/v1/events")
                .header("host", host)
                .header("accept", "text/event-stream");
            if let Some(t) = token {
                builder = builder.header("authorization", format!("Bearer {t}"));
            }
            let req = builder
                .body(http_body_util::Empty::<bytes::Bytes>::new())
                .expect("valid request");

            let response = sender.send_request(req).await?;
            let status = response.status();
            if !status.is_success() {
                // Collect the error body and parse ProblemDetails, mirroring
                // the pattern in `send_over_io` / `raw()`.
                let full = response.into_body().collect().await?.to_bytes();
                let problem: ProblemDetails =
                    serde_json::from_slice(&full).unwrap_or(ProblemDetails {
                        type_: "/errors/unknown".into(),
                        title: status.canonical_reason().unwrap_or("Unknown").into(),
                        status: status.as_u16(),
                        detail: None,
                        instance: None,
                    });
                return Err(ClientError::Api {
                    status: problem.status,
                    title: problem.title,
                    detail: problem.detail,
                });
            }
            Ok(response.into_body())
        }

        /// Pump frames from a `hyper::body::Incoming` body, parse SSE events,
        /// and forward them to `tx`.
        async fn pump(mut body: Incoming, tx: tokio::sync::mpsc::Sender<Result<ServerEvent>>) {
            let mut buf: Vec<u8> = Vec::new();
            loop {
                match body.frame().await {
                    Some(Ok(frame)) => {
                        if let Ok(data) = frame.into_data() {
                            buf.extend_from_slice(&data);
                            let events = parse_sse_chunk(&mut buf);
                            for ev in events {
                                if tx.send(Ok(ev)).await.is_err() {
                                    return; // receiver dropped
                                }
                            }
                        }
                    }
                    Some(Err(e)) => {
                        let _ = tx.send(Err(ClientError::Http(e))).await;
                        return;
                    }
                    None => return, // server closed the stream
                }
            }
        }

        match self {
            Client::Uds { socket_path } => {
                #[cfg(unix)]
                let result: Result<ReceiverStream<Result<ServerEvent>>> = {
                    let stream = tokio::net::UnixStream::connect(socket_path).await?;
                    let body =
                        open_sse_connection(TokioIo::new(stream), "cryptal.local", None).await?;
                    tokio::spawn(pump(body, tx));
                    Ok(ReceiverStream::new(rx))
                };
                #[cfg(not(unix))]
                let result: Result<ReceiverStream<Result<ServerEvent>>> = {
                    let _ = socket_path;
                    Err(ClientError::Io(std::io::Error::other(
                        "UDS transport not supported on this platform",
                    )))
                };
                result
            }
            Client::Tcp {
                url,
                token,
                rustls_config,
            } => {
                let host = url
                    .host_str()
                    .ok_or_else(|| ClientError::Config("TCP url missing host".into()))?;
                let port = url.port_or_known_default().unwrap_or(443);
                let addr = format!("{host}:{port}");
                let tcp = TcpStream::connect(&addr).await?;
                let body = match rustls_config {
                    Some(cfg) => {
                        let connector = TlsConnector::from(cfg.clone());
                        let server_name = ServerName::try_from(host.to_string())
                            .map_err(|e| ClientError::Tls(format!("invalid SNI: {e}")))?;
                        let tls = connector
                            .connect(server_name, tcp)
                            .await
                            .map_err(|e| ClientError::Tls(e.to_string()))?;
                        open_sse_connection(TokioIo::new(tls), host, Some(token.as_str())).await?
                    }
                    None => {
                        open_sse_connection(TokioIo::new(tcp), host, Some(token.as_str())).await?
                    }
                };
                tokio::spawn(pump(body, tx));
                Ok(ReceiverStream::new(rx))
            }
        }
    }
}
