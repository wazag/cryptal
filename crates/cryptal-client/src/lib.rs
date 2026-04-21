use cryptal_proto::{
    CreateProjectRequest, ListProjectsResponse, ProblemDetails, ProjectDto,
    UpdateProjectRequest,
};
use http_body_util::{BodyExt, Full};
use hyper::{body::Bytes, Method, Request};
use hyper_util::rt::TokioIo;
use serde::{de::DeserializeOwned, Serialize};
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
        self.send_json(Method::POST, "/v1/projects", &CreateProjectRequest {
            slug: slug.into(),
            name: name.into(),
        })
        .await
    }

    pub async fn get_project(&self, slug: &str) -> Result<ProjectDto> {
        self.send_empty(Method::GET, &format!("/v1/projects/{slug}")).await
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

    async fn raw(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>> {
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
        let problem: ProblemDetails = serde_json::from_slice(&full)
            .unwrap_or(ProblemDetails {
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
