use cryptal_proto::{
    AccessTokenMintResponse, CreateEnvironmentRequest, CreateFolderImportRequest,
    CreateFolderRequest, CreateIdentityKindRequest, CreateIdentityRequest, CreateProjectRequest,
    CreateTagRequest, EnvironmentDto, FolderDto, FolderImportDto, IdentityDto, IdentityKindDto,
    ListAccessTokensResponse, ListEnvironmentsResponse, ListFolderImportsResponse,
    ListFoldersResponse, ListIdentitiesResponse, ListIdentityKindsResponse, ListProjectsResponse,
    ListSecretVersionsResponse, ListSecretsResponse, ListTagsResponse, MintTokenRequest,
    ProblemDetails, ProjectDto, PutSecretRequest, RestoreVersionRequest,
    SecretVersionWithValueDto, SecretWithValueDto, TagDto, UpdateEnvironmentRequest,
    UpdateFolderImportRequest, UpdateFolderRequest, UpdateIdentityRequest, UpdateProjectRequest,
    UpdateTagRequest,
};
use http_body_util::{BodyExt, Full};
use hyper::{Method, Request, body::Bytes};
use hyper_util::rt::TokioIo;
use serde::{Serialize, de::DeserializeOwned};
use std::path::{Path, PathBuf};
use thiserror::Error;
use tokio::net::UnixStream;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("http: {0}")]
    Http(#[from] hyper::Error),
    #[error("serde: {0}")]
    Serde(#[from] serde_json::Error),
    #[error("api error {status}: {title}{}", .detail.as_ref().map(|d| format!(" — {d}")).unwrap_or_default())]
    Api {
        status: u16,
        title: String,
        detail: Option<String>,
    },
}

pub type Result<T> = std::result::Result<T, ClientError>;

#[derive(Clone)]
pub struct Client {
    socket_path: PathBuf,
}

impl Client {
    pub fn unix(socket_path: impl AsRef<Path>) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_path_buf(),
        }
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

    async fn send_json<B: Serialize, R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: &B,
    ) -> Result<R> {
        let bytes = serde_json::to_vec(body)?;
        self.send_raw(method, path, Some(bytes)).await
    }

    async fn send_empty<R: DeserializeOwned>(&self, method: Method, path: &str) -> Result<R> {
        self.send_raw(method, path, None).await
    }

    async fn send_empty_allow_empty<R: DeserializeOwned + Default>(
        &self,
        method: Method,
        path: &str,
    ) -> Result<R> {
        let res = self.raw(method, path, None).await?;
        if res.is_empty() {
            return Ok(R::default());
        }
        Ok(serde_json::from_slice(&res)?)
    }

    async fn send_raw<R: DeserializeOwned>(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<R> {
        let bytes = self.raw(method, path, body).await?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    async fn raw(&self, method: Method, path: &str, body: Option<Vec<u8>>) -> Result<Vec<u8>> {
        let stream = UnixStream::connect(&self.socket_path).await?;
        let io = TokioIo::new(stream);
        let (mut sender, conn) =
            hyper::client::conn::http1::handshake::<_, Full<Bytes>>(io).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let body_bytes = body.unwrap_or_default();
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("host", "cryptal.local")
            .header("content-type", "application/json")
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

    #[allow(clippy::too_many_arguments)]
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
    #[allow(clippy::too_many_arguments)]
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

    #[allow(clippy::too_many_arguments)]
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
        self.send_empty(
            Method::GET,
            &format!("/v1/identities/{identity_id}/tokens"),
        )
        .await
    }

    pub async fn revoke_token(&self, token_id: &str) -> Result<()> {
        let _resp: serde_json::Value = self
            .send_empty_allow_empty(Method::DELETE, &format!("/v1/tokens/{token_id}"))
            .await?;
        Ok(())
    }
}
