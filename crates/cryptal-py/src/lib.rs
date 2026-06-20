use cryptal_client::{Client as RustClient, ClientError};
use pyo3::exceptions::{PyKeyError, PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::PyDict;
use std::path::PathBuf;
use std::sync::Arc;

fn map_err(e: ClientError) -> PyErr {
    match &e {
        ClientError::Api {
            status,
            title,
            detail,
        } => match *status {
            401 | 403 => pyo3::exceptions::PyPermissionError::new_err(format!(
                "{title}{}",
                detail
                    .as_deref()
                    .map(|d| format!(": {d}"))
                    .unwrap_or_default()
            )),
            404 => PyKeyError::new_err(format!(
                "{title}{}",
                detail
                    .as_deref()
                    .map(|d| format!(": {d}"))
                    .unwrap_or_default()
            )),
            400 | 409 => PyValueError::new_err(format!(
                "{title}{}",
                detail
                    .as_deref()
                    .map(|d| format!(": {d}"))
                    .unwrap_or_default()
            )),
            _ => PyRuntimeError::new_err(e.to_string()),
        },
        _ => PyRuntimeError::new_err(e.to_string()),
    }
}

fn parse_fingerprint(s: &str) -> std::result::Result<[u8; 32], String> {
    let trimmed = s.trim_start_matches("sha256:").replace(':', "");
    if trimmed.len() != 64 {
        return Err(format!("expected 64 hex chars, got {}", trimmed.len()));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&trimmed[i * 2..i * 2 + 2], 16)
            .map_err(|e| format!("invalid hex at byte {i}: {e}"))?;
    }
    Ok(out)
}

#[pyclass]
struct Client {
    inner: Arc<RustClient>,
    runtime: Arc<tokio::runtime::Runtime>,
}

#[pymethods]
impl Client {
    #[new]
    #[pyo3(signature = (
        socket_path = None,
        url = None,
        token = None,
        trust_cert_path = None,
        trust_fingerprint = None,
        trust_system_roots = false,
    ))]
    fn new(
        socket_path: Option<String>,
        url: Option<String>,
        token: Option<String>,
        trust_cert_path: Option<String>,
        trust_fingerprint: Option<String>,
        trust_system_roots: bool,
    ) -> PyResult<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()
            .map_err(|e| PyRuntimeError::new_err(format!("tokio runtime: {e}")))?;

        let inner = match (socket_path, url) {
            (Some(s), None) => RustClient::unix(PathBuf::from(s)),
            (None, Some(u)) => {
                let token =
                    token.ok_or_else(|| PyValueError::new_err("token is required for TCP URL"))?;
                let mut trust_count = 0u8;
                if trust_cert_path.is_some() {
                    trust_count += 1;
                }
                if trust_fingerprint.is_some() {
                    trust_count += 1;
                }
                if trust_system_roots {
                    trust_count += 1;
                }
                let mut builder = RustClient::tcp(&u).token(&token);
                if u.starts_with("https") {
                    if trust_count == 0 {
                        return Err(PyValueError::new_err(
                            "a trust mode is required for https (trust_cert_path / trust_fingerprint / trust_system_roots)",
                        ));
                    }
                    if trust_count > 1 {
                        return Err(PyValueError::new_err(
                            "specify exactly one of trust_cert_path, trust_fingerprint, trust_system_roots",
                        ));
                    }
                    if let Some(p) = trust_cert_path {
                        builder = builder
                            .trust_cert_file(&p)
                            .map_err(|e| PyValueError::new_err(format!("trust_cert_file: {e}")))?;
                    } else if let Some(fp) = trust_fingerprint {
                        let bytes = parse_fingerprint(&fp).map_err(|e| {
                            PyValueError::new_err(format!("trust_fingerprint: {e}"))
                        })?;
                        builder = builder.trust_fingerprint_sha256(bytes);
                    } else {
                        builder = builder.trust_system_roots();
                    }
                } else if trust_count > 0 {
                    return Err(PyValueError::new_err(
                        "trust mode is not allowed for http:// URLs",
                    ));
                }
                builder
                    .build()
                    .map_err(|e| PyValueError::new_err(format!("TCP client build: {e}")))?
            }
            (Some(_), Some(_)) => {
                return Err(PyValueError::new_err(
                    "specify either socket_path or url, not both",
                ));
            }
            (None, None) => {
                return Err(PyValueError::new_err(
                    "one of socket_path or url is required",
                ));
            }
        };

        Ok(Self {
            inner: Arc::new(inner),
            runtime: Arc::new(rt),
        })
    }

    fn create_project(&self, py: Python<'_>, slug: &str, name: &str) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let slug = slug.to_string();
        let name = name.to_string();
        let dto = py
            .detach(|| {
                self.runtime
                    .block_on(async move { c.create_project(&slug, &name).await })
            })
            .map_err(map_err)?;
        dto_to_dict(py, &dto)
    }

    fn get_project(&self, py: Python<'_>, slug: &str) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let slug = slug.to_string();
        let dto = py
            .detach(|| {
                self.runtime
                    .block_on(async move { c.get_project(&slug).await })
            })
            .map_err(map_err)?;
        dto_to_dict(py, &dto)
    }

    fn list_projects(&self, py: Python<'_>) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let resp = py
            .detach(|| {
                self.runtime
                    .block_on(async move { c.list_projects().await })
            })
            .map_err(map_err)?;
        resp.projects.iter().map(|d| dto_to_dict(py, d)).collect()
    }

    #[pyo3(signature = (slug, new_name=None))]
    fn update_project(
        &self,
        py: Python<'_>,
        slug: &str,
        new_name: Option<&str>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let slug = slug.to_string();
        let new_name = new_name.map(|s| s.to_string());
        let dto = py
            .detach(|| {
                self.runtime
                    .block_on(async move { c.update_project(&slug, new_name.as_deref()).await })
            })
            .map_err(map_err)?;
        dto_to_dict(py, &dto)
    }

    fn delete_project(&self, py: Python<'_>, slug: &str) -> PyResult<()> {
        let c = self.inner.clone();
        let slug = slug.to_string();
        py.detach(|| {
            self.runtime
                .block_on(async move { c.delete_project(&slug).await })
        })
        .map_err(map_err)
    }

    // ---- Environments ----
    #[pyo3(signature = (project, slug, name, position=None))]
    fn create_environment(
        &self,
        py: Python<'_>,
        project: &str,
        slug: &str,
        name: &str,
        position: Option<i64>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let slug = slug.to_string();
        let name = name.to_string();
        let dto = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.create_environment(&project, &slug, &name, position).await
                })
            })
            .map_err(map_err)?;
        env_dto_to_dict(py, &dto)
    }

    fn get_environment(&self, py: Python<'_>, project: &str, env: &str) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let dto = py
            .detach(|| {
                self.runtime
                    .block_on(async move { c.get_environment(&project, &env).await })
            })
            .map_err(map_err)?;
        env_dto_to_dict(py, &dto)
    }

    fn list_environments(&self, py: Python<'_>, project: &str) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let resp = py
            .detach(|| {
                self.runtime
                    .block_on(async move { c.list_environments(&project).await })
            })
            .map_err(map_err)?;
        resp.environments
            .iter()
            .map(|e| env_dto_to_dict(py, e))
            .collect()
    }

    #[pyo3(signature = (project, env, name=None, position=None))]
    fn update_environment(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        name: Option<&str>,
        position: Option<i64>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let name = name.map(|s| s.to_string());
        let dto = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.update_environment(&project, &env, name.as_deref(), position)
                        .await
                })
            })
            .map_err(map_err)?;
        env_dto_to_dict(py, &dto)
    }

    fn delete_environment(&self, py: Python<'_>, project: &str, env: &str) -> PyResult<()> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        py.detach(|| {
            self.runtime
                .block_on(async move { c.delete_environment(&project, &env).await })
        })
        .map_err(map_err)
    }

    // ---- Folders ----
    fn create_folder(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        parent_path: &str,
        name: &str,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let parent_path = parent_path.to_string();
        let name = name.to_string();
        let dto = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.create_folder(&project, &env, &parent_path, &name).await
                })
            })
            .map_err(map_err)?;
        folder_dto_to_dict(py, &dto)
    }

    fn list_folders(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
    ) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let resp = py
            .detach(|| {
                self.runtime
                    .block_on(async move { c.list_folders(&project, &env, &path).await })
            })
            .map_err(map_err)?;
        resp.folders
            .iter()
            .map(|f| folder_dto_to_dict(py, f))
            .collect()
    }

    #[pyo3(signature = (project, env, path, new_name=None, new_parent_path=None))]
    fn update_folder(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        new_name: Option<&str>,
        new_parent_path: Option<&str>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let new_name = new_name.map(|s| s.to_string());
        let new_parent_path = new_parent_path.map(|s| s.to_string());
        let dto = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.update_folder(
                        &project,
                        &env,
                        &path,
                        new_name.as_deref(),
                        new_parent_path.as_deref(),
                    )
                    .await
                })
            })
            .map_err(map_err)?;
        folder_dto_to_dict(py, &dto)
    }

    fn delete_folder(&self, py: Python<'_>, project: &str, env: &str, path: &str) -> PyResult<()> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        py.detach(|| {
            self.runtime
                .block_on(async move { c.delete_folder(&project, &env, &path).await })
        })
        .map_err(map_err)
    }

    // ---- Secrets ----
    #[pyo3(signature = (project, env, path, name, value, comment=None))]
    fn put_secret(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        value: &str,
        comment: Option<&str>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let value = value.to_string();
        let comment = comment.map(|s| s.to_string());
        let dto = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.put_secret(&project, &env, &path, &name, &value, comment.as_deref())
                        .await
                })
            })
            .map_err(map_err)?;
        secret_value_dto_to_dict(py, &dto)
    }

    #[pyo3(signature = (project, env, path, name, include_tags=false, include_imports=false))]
    fn get_secret(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        include_tags: bool,
        include_imports: bool,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let dto = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.get_secret(&project, &env, &path, &name, include_tags, include_imports)
                        .await
                })
            })
            .map_err(map_err)?;
        secret_value_dto_to_dict(py, &dto)
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (project, env, path, recursive=false, include_tags=false, tags=None, include_imports=false))]
    fn list_secrets(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        recursive: bool,
        include_tags: bool,
        tags: Option<Vec<String>>,
        include_imports: bool,
    ) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let tags_vec = tags.unwrap_or_default();
        let resp = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.list_secrets(
                        &project,
                        &env,
                        &path,
                        recursive,
                        include_tags,
                        &tags_vec,
                        include_imports,
                    )
                    .await
                })
            })
            .map_err(map_err)?;
        resp.secrets
            .iter()
            .map(|s| secret_value_dto_to_dict(py, s))
            .collect()
    }

    fn delete_secret(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> PyResult<()> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        py.detach(|| {
            self.runtime
                .block_on(async move { c.delete_secret(&project, &env, &path, &name).await })
        })
        .map_err(map_err)
    }

    fn list_versions_for_secret(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let resp = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.list_versions_for_secret(&project, &env, &path, &name)
                        .await
                })
            })
            .map_err(map_err)?;
        resp.versions
            .iter()
            .map(|m| version_meta_dto_to_dict(py, m))
            .collect()
    }

    fn get_secret_version(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        version: i64,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let dto = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.get_secret_version(&project, &env, &path, &name, version)
                        .await
                })
            })
            .map_err(map_err)?;
        version_with_value_dto_to_dict(py, &dto)
    }

    // ---- Personal Secrets ----
    #[pyo3(signature = (project, env, path, name, value, comment=None))]
    fn put_personal_secret(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        value: &str,
        comment: Option<&str>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let value = value.to_string();
        let comment = comment.map(|s| s.to_string());
        let dto = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.put_personal_secret(&project, &env, &path, &name, &value, comment.as_deref())
                        .await
                })
            })
            .map_err(map_err)?;
        secret_value_dto_to_dict(py, &dto)
    }

    fn get_personal_secret(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let dto = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.get_personal_secret(&project, &env, &path, &name).await
                })
            })
            .map_err(map_err)?;
        secret_value_dto_to_dict(py, &dto)
    }

    fn list_personal_secrets(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
    ) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let resp = py
            .detach(|| {
                self.runtime
                    .block_on(async move { c.list_personal_secrets(&project, &env, &path).await })
            })
            .map_err(map_err)?;
        resp.secrets
            .iter()
            .map(|s| secret_value_dto_to_dict(py, s))
            .collect()
    }

    fn delete_personal_secret(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> PyResult<()> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        py.detach(|| {
            self.runtime.block_on(async move {
                c.delete_personal_secret(&project, &env, &path, &name).await
            })
        })
        .map_err(map_err)
    }

    #[pyo3(signature = (project, env, path, name, version, comment=None))]
    fn restore_personal_version(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        version: i64,
        comment: Option<&str>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let comment = comment.map(|s| s.to_string());
        let dto = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.restore_personal_version(
                        &project,
                        &env,
                        &path,
                        &name,
                        version,
                        comment.as_deref(),
                    )
                    .await
                })
            })
            .map_err(map_err)?;
        secret_value_dto_to_dict(py, &dto)
    }

    fn get_secret_resolved(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let dto = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.get_secret_resolved(&project, &env, &path, &name).await
                })
            })
            .map_err(map_err)?;
        secret_value_dto_to_dict(py, &dto)
    }

    fn get_secret_expanded(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        resolve: bool,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let dto = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.get_secret_expanded(&project, &env, &path, &name, resolve)
                        .await
                })
            })
            .map_err(map_err)?;
        secret_value_dto_to_dict(py, &dto)
    }

    fn get_secret_resolved_through_imports(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let dto = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.get_secret_resolved_through_imports(&project, &env, &path, &name)
                        .await
                })
            })
            .map_err(map_err)?;
        secret_value_dto_to_dict(py, &dto)
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (project, env, path, name, version, comment=None))]
    fn restore_secret_version(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        version: i64,
        comment: Option<&str>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let comment = comment.map(|s| s.to_string());
        let dto = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.restore_secret_version(
                        &project,
                        &env,
                        &path,
                        &name,
                        version,
                        comment.as_deref(),
                    )
                    .await
                })
            })
            .map_err(map_err)?;
        secret_value_dto_to_dict(py, &dto)
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (project, env, path, name, keep_last, older_than=None))]
    fn prune_versions(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        keep_last: i64,
        older_than: Option<i64>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let dto = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.prune_versions(&project, &env, &path, &name, keep_last, older_than)
                        .await
                })
            })
            .map_err(map_err)?;
        let d = PyDict::new(py);
        d.set_item("deleted", dto.deleted)?;
        Ok(d.into())
    }

    // ---- Tags ----
    #[pyo3(signature = (project, slug, color=None))]
    fn create_tag(
        &self,
        py: Python<'_>,
        project: &str,
        slug: &str,
        color: Option<&str>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let slug = slug.to_string();
        let color = color.map(|s| s.to_string());
        let dto = py
            .detach(|| {
                self.runtime
                    .block_on(async move { c.create_tag(&project, &slug, color.as_deref()).await })
            })
            .map_err(map_err)?;
        tag_dto_to_dict(py, &dto)
    }

    fn get_tag(&self, py: Python<'_>, project: &str, slug: &str) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let slug = slug.to_string();
        let dto = py
            .detach(|| {
                self.runtime
                    .block_on(async move { c.get_tag(&project, &slug).await })
            })
            .map_err(map_err)?;
        tag_dto_to_dict(py, &dto)
    }

    fn list_tags(&self, py: Python<'_>, project: &str) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let resp = py
            .detach(|| {
                self.runtime
                    .block_on(async move { c.list_tags(&project).await })
            })
            .map_err(map_err)?;
        resp.tags.iter().map(|t| tag_dto_to_dict(py, t)).collect()
    }

    #[pyo3(signature = (project, slug, new_slug=None, new_color=None))]
    fn update_tag(
        &self,
        py: Python<'_>,
        project: &str,
        slug: &str,
        new_slug: Option<&str>,
        new_color: Option<&str>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let slug = slug.to_string();
        let new_slug = new_slug.map(|s| s.to_string());
        let new_color = new_color.map(|s| s.to_string());
        let dto = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.update_tag(&project, &slug, new_slug.as_deref(), new_color.as_deref())
                        .await
                })
            })
            .map_err(map_err)?;
        tag_dto_to_dict(py, &dto)
    }

    fn delete_tag(&self, py: Python<'_>, project: &str, slug: &str) -> PyResult<()> {
        let c = self.inner.clone();
        let project = project.to_string();
        let slug = slug.to_string();
        py.detach(|| {
            self.runtime
                .block_on(async move { c.delete_tag(&project, &slug).await })
        })
        .map_err(map_err)
    }

    fn attach_tag(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        tag: &str,
    ) -> PyResult<()> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let tag = tag.to_string();
        py.detach(|| {
            self.runtime
                .block_on(async move { c.attach_tag(&project, &env, &path, &name, &tag).await })
        })
        .map_err(map_err)
    }

    fn detach_tag(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        path: &str,
        name: &str,
        tag: &str,
    ) -> PyResult<()> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let path = path.to_string();
        let name = name.to_string();
        let tag = tag.to_string();
        py.detach(|| {
            self.runtime
                .block_on(async move { c.detach_tag(&project, &env, &path, &name, &tag).await })
        })
        .map_err(map_err)
    }

    // ---- Imports ----
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (project, env, parent_path, source_env, source_path, recursive=false, position=None))]
    fn create_folder_import(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        parent_path: &str,
        source_env: &str,
        source_path: &str,
        recursive: bool,
        position: Option<i64>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let parent_path = parent_path.to_string();
        let source_env = source_env.to_string();
        let source_path = source_path.to_string();
        let dto = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.create_folder_import(
                        &project,
                        &env,
                        &parent_path,
                        &source_env,
                        &source_path,
                        recursive,
                        position,
                    )
                    .await
                })
            })
            .map_err(map_err)?;
        folder_import_dto_to_dict(py, &dto)
    }

    fn list_folder_imports(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        parent_path: &str,
    ) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let parent_path = parent_path.to_string();
        let resp = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.list_folder_imports(&project, &env, &parent_path).await
                })
            })
            .map_err(map_err)?;
        resp.imports
            .iter()
            .map(|i| folder_import_dto_to_dict(py, i))
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (project, env, import_id, new_source_env=None, new_source_path=None, new_recursive=None, new_position=None))]
    fn update_folder_import(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        import_id: &str,
        new_source_env: Option<&str>,
        new_source_path: Option<&str>,
        new_recursive: Option<bool>,
        new_position: Option<i64>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let import_id = import_id.to_string();
        let new_source_env = new_source_env.map(|s| s.to_string());
        let new_source_path = new_source_path.map(|s| s.to_string());
        let dto = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.update_folder_import(
                        &project,
                        &env,
                        &import_id,
                        new_source_env.as_deref(),
                        new_source_path.as_deref(),
                        new_recursive,
                        new_position,
                    )
                    .await
                })
            })
            .map_err(map_err)?;
        folder_import_dto_to_dict(py, &dto)
    }

    fn delete_folder_import(
        &self,
        py: Python<'_>,
        project: &str,
        env: &str,
        import_id: &str,
    ) -> PyResult<()> {
        let c = self.inner.clone();
        let project = project.to_string();
        let env = env.to_string();
        let import_id = import_id.to_string();
        py.detach(|| {
            self.runtime
                .block_on(async move { c.delete_folder_import(&project, &env, &import_id).await })
        })
        .map_err(map_err)
    }

    // ---- Identity kinds ----
    #[pyo3(signature = (slug, description=None))]
    fn create_identity_kind(
        &self,
        py: Python<'_>,
        slug: &str,
        description: Option<&str>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let slug = slug.to_string();
        let description = description.map(|s| s.to_string());
        let dto = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.create_identity_kind(&slug, description.as_deref()).await
                })
            })
            .map_err(map_err)?;
        identity_kind_dto_to_dict(py, &dto)
    }

    fn list_identity_kinds(&self, py: Python<'_>) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let resp = py
            .detach(|| {
                self.runtime
                    .block_on(async move { c.list_identity_kinds().await })
            })
            .map_err(map_err)?;
        resp.identity_kinds
            .iter()
            .map(|k| identity_kind_dto_to_dict(py, k))
            .collect()
    }

    fn delete_identity_kind(&self, py: Python<'_>, slug: &str) -> PyResult<()> {
        let c = self.inner.clone();
        let slug = slug.to_string();
        py.detach(|| {
            self.runtime
                .block_on(async move { c.delete_identity_kind(&slug).await })
        })
        .map_err(map_err)
    }

    // ---- Identities ----
    fn create_identity(&self, py: Python<'_>, name: &str, kind: &str) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let name = name.to_string();
        let kind = kind.to_string();
        let dto = py
            .detach(|| {
                self.runtime
                    .block_on(async move { c.create_identity(&name, &kind).await })
            })
            .map_err(map_err)?;
        identity_dto_to_dict(py, &dto)
    }

    fn get_identity(&self, py: Python<'_>, id: &str) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let id = id.to_string();
        let dto = py
            .detach(|| {
                self.runtime
                    .block_on(async move { c.get_identity(&id).await })
            })
            .map_err(map_err)?;
        identity_dto_to_dict(py, &dto)
    }

    fn list_identities(&self, py: Python<'_>) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let resp = py
            .detach(|| {
                self.runtime
                    .block_on(async move { c.list_identities().await })
            })
            .map_err(map_err)?;
        resp.identities
            .iter()
            .map(|i| identity_dto_to_dict(py, i))
            .collect()
    }

    #[pyo3(signature = (id, name=None, kind=None))]
    fn update_identity(
        &self,
        py: Python<'_>,
        id: &str,
        name: Option<&str>,
        kind: Option<&str>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let id = id.to_string();
        let name = name.map(|s| s.to_string());
        let kind = kind.map(|s| s.to_string());
        let dto = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.update_identity(&id, name.as_deref(), kind.as_deref())
                        .await
                })
            })
            .map_err(map_err)?;
        identity_dto_to_dict(py, &dto)
    }

    fn delete_identity(&self, py: Python<'_>, id: &str) -> PyResult<()> {
        let c = self.inner.clone();
        let id = id.to_string();
        py.detach(|| {
            self.runtime
                .block_on(async move { c.delete_identity(&id).await })
        })
        .map_err(map_err)
    }

    // ---- Access tokens ----
    #[pyo3(signature = (identity_id, scope, expires_at=None))]
    fn mint_token(
        &self,
        py: Python<'_>,
        identity_id: &str,
        scope: Vec<String>,
        expires_at: Option<i64>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let identity_id = identity_id.to_string();
        let resp = py
            .detach(|| {
                self.runtime
                    .block_on(async move { c.mint_token(&identity_id, &scope, expires_at).await })
            })
            .map_err(map_err)?;
        mint_response_to_dict(py, &resp)
    }

    fn list_tokens(&self, py: Python<'_>, identity_id: &str) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let identity_id = identity_id.to_string();
        let resp = py
            .detach(|| {
                self.runtime
                    .block_on(async move { c.list_tokens(&identity_id).await })
            })
            .map_err(map_err)?;
        resp.tokens
            .iter()
            .map(|m| token_meta_dto_to_dict(py, m))
            .collect()
    }

    fn revoke_token(&self, py: Python<'_>, token_id: &str) -> PyResult<()> {
        let c = self.inner.clone();
        let token_id = token_id.to_string();
        py.detach(|| {
            self.runtime
                .block_on(async move { c.revoke_token(&token_id).await })
        })
        .map_err(map_err)
    }

    // ---- Audit ----
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (project=None, actor=None, action=None, since=None, until=None, limit=None, offset=None))]
    fn list_audit_events(
        &self,
        py: Python<'_>,
        project: Option<&str>,
        actor: Option<&str>,
        action: Option<&str>,
        since: Option<i64>,
        until: Option<i64>,
        limit: Option<i64>,
        offset: Option<i64>,
    ) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let project = project.map(|s| s.to_string());
        let actor = actor.map(|s| s.to_string());
        let action = action.map(|s| s.to_string());
        let resp = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.list_audit_events(
                        project.as_deref(),
                        actor.as_deref(),
                        action.as_deref(),
                        since,
                        until,
                        limit,
                        offset,
                    )
                    .await
                })
            })
            .map_err(map_err)?;
        resp.events
            .iter()
            .map(|e| audit_event_dto_to_dict(py, e))
            .collect()
    }

    // ---- Members ----

    #[pyo3(signature = (identity_id, role, project=None))]
    fn assign_member(
        &self,
        py: Python<'_>,
        identity_id: &str,
        role: &str,
        project: Option<&str>,
    ) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let identity_id = identity_id.to_string();
        let role = role.to_string();
        let project = project.map(|s| s.to_string());
        let dto = py
            .detach(|| {
                self.runtime.block_on(async move {
                    c.assign_member(project.as_deref(), &identity_id, &role)
                        .await
                })
            })
            .map_err(map_err)?;
        role_assignment_dto_to_dict(py, &dto)
    }

    #[pyo3(signature = (project=None))]
    fn list_members(&self, py: Python<'_>, project: Option<&str>) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let project = project.map(|s| s.to_string());
        let resp = py
            .detach(|| {
                self.runtime
                    .block_on(async move { c.list_members(project.as_deref()).await })
            })
            .map_err(map_err)?;
        resp.members
            .iter()
            .map(|d| role_assignment_dto_to_dict(py, d))
            .collect()
    }

    #[pyo3(signature = (identity_id, project=None, role=None))]
    fn remove_member(
        &self,
        py: Python<'_>,
        identity_id: &str,
        project: Option<&str>,
        role: Option<&str>,
    ) -> PyResult<()> {
        let c = self.inner.clone();
        let identity_id = identity_id.to_string();
        let project = project.map(|s| s.to_string());
        let role = role.map(|s| s.to_string());
        py.detach(|| {
            self.runtime.block_on(async move {
                c.remove_member(project.as_deref(), &identity_id, role.as_deref())
                    .await
            })
        })
        .map_err(map_err)
    }
}

fn dto_to_dict(py: Python<'_>, d: &cryptal_proto::ProjectDto) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &d.id)?;
    dict.set_item("slug", &d.slug)?;
    dict.set_item("name", &d.name)?;
    dict.set_item("created_at", d.created_at)?;
    dict.set_item("updated_at", d.updated_at)?;
    Ok(dict.into())
}

fn env_dto_to_dict(py: Python<'_>, e: &cryptal_proto::EnvironmentDto) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &e.id)?;
    dict.set_item("project_id", &e.project_id)?;
    dict.set_item("slug", &e.slug)?;
    dict.set_item("name", &e.name)?;
    dict.set_item("position", e.position)?;
    dict.set_item("created_at", e.created_at)?;
    dict.set_item("updated_at", e.updated_at)?;
    Ok(dict.into())
}

fn folder_dto_to_dict(py: Python<'_>, f: &cryptal_proto::FolderDto) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &f.id)?;
    dict.set_item("environment_id", &f.environment_id)?;
    dict.set_item("parent_id", &f.parent_id)?;
    dict.set_item("name", &f.name)?;
    dict.set_item("path", &f.path)?;
    dict.set_item("created_at", f.created_at)?;
    dict.set_item("updated_at", f.updated_at)?;
    Ok(dict.into())
}

fn import_source_dto_to_dict(
    py: Python<'_>,
    s: &cryptal_proto::ImportSourceDto,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("env", &s.env)?;
    dict.set_item("path", &s.path)?;
    Ok(dict.into())
}

fn folder_import_dto_to_dict(
    py: Python<'_>,
    i: &cryptal_proto::FolderImportDto,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &i.id)?;
    dict.set_item("folder_id", &i.folder_id)?;
    dict.set_item("source_env_id", &i.source_env_id)?;
    dict.set_item("source_env_slug", &i.source_env_slug)?;
    dict.set_item("source_path", &i.source_path)?;
    dict.set_item("source_recursive", i.source_recursive)?;
    dict.set_item("position", i.position)?;
    Ok(dict.into())
}

fn secret_value_dto_to_dict(
    py: Python<'_>,
    s: &cryptal_proto::SecretWithValueDto,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &s.id)?;
    dict.set_item("folder_id", &s.folder_id)?;
    dict.set_item("path", &s.path)?;
    dict.set_item("name", &s.name)?;
    dict.set_item("value", &s.value)?;
    dict.set_item("current_version", s.current_version)?;
    dict.set_item("created_at", s.created_at)?;
    dict.set_item("updated_at", s.updated_at)?;
    let tags: Vec<Py<PyDict>> = s
        .tags
        .iter()
        .map(|t| tag_dto_to_dict(py, t))
        .collect::<PyResult<Vec<_>>>()?;
    dict.set_item("tags", tags)?;
    let imported_from = match &s.imported_from {
        Some(src) => {
            let d = import_source_dto_to_dict(py, src)?;
            d.into_any()
        }
        None => py.None(),
    };
    dict.set_item("imported_from", imported_from)?;
    dict.set_item("is_personal", s.is_personal)?;
    Ok(dict.into())
}

fn tag_dto_to_dict(py: Python<'_>, t: &cryptal_proto::TagDto) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &t.id)?;
    dict.set_item("project_id", &t.project_id)?;
    dict.set_item("slug", &t.slug)?;
    dict.set_item("color", &t.color)?;
    Ok(dict.into())
}

fn version_meta_dto_to_dict(
    py: Python<'_>,
    m: &cryptal_proto::SecretVersionMetaDto,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &m.id)?;
    dict.set_item("version", m.version)?;
    dict.set_item("created_at", m.created_at)?;
    dict.set_item("comment", &m.comment)?;
    Ok(dict.into())
}

fn version_with_value_dto_to_dict(
    py: Python<'_>,
    v: &cryptal_proto::SecretVersionWithValueDto,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &v.id)?;
    dict.set_item("version", v.version)?;
    dict.set_item("value", &v.value)?;
    dict.set_item("comment", &v.comment)?;
    dict.set_item("created_at", v.created_at)?;
    Ok(dict.into())
}

fn identity_kind_dto_to_dict(
    py: Python<'_>,
    k: &cryptal_proto::IdentityKindDto,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("slug", &k.slug)?;
    dict.set_item("description", &k.description)?;
    dict.set_item("created_at", k.created_at)?;
    Ok(dict.into())
}

fn identity_dto_to_dict(py: Python<'_>, i: &cryptal_proto::IdentityDto) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &i.id)?;
    dict.set_item("name", &i.name)?;
    dict.set_item("kind", &i.kind)?;
    dict.set_item("created_at", i.created_at)?;
    Ok(dict.into())
}

fn token_meta_dto_to_dict(
    py: Python<'_>,
    m: &cryptal_proto::AccessTokenMetaDto,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &m.id)?;
    dict.set_item("identity_id", &m.identity_id)?;
    dict.set_item("scope", &m.scope)?;
    dict.set_item("expires_at", m.expires_at)?;
    dict.set_item("created_at", m.created_at)?;
    dict.set_item("last_used_at", m.last_used_at)?;
    Ok(dict.into())
}

fn mint_response_to_dict(
    py: Python<'_>,
    r: &cryptal_proto::AccessTokenMintResponse,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("token", &r.token)?;
    let meta = token_meta_dto_to_dict(py, &r.meta)?;
    dict.set_item("meta", meta)?;
    Ok(dict.into())
}

fn audit_event_dto_to_dict(
    py: Python<'_>,
    e: &cryptal_proto::AuditEventDto,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &e.id)?;
    dict.set_item("ts", e.ts)?;
    dict.set_item("actor_id", &e.actor_id)?;
    dict.set_item("action", &e.action)?;
    dict.set_item("project_id", &e.project_id)?;
    dict.set_item("environment_id", &e.environment_id)?;
    dict.set_item("resource_path", &e.resource_path)?;
    dict.set_item("metadata_json", &e.metadata_json)?;
    Ok(dict.into())
}

fn role_assignment_dto_to_dict(
    py: Python<'_>,
    dto: &cryptal_proto::RoleAssignmentDto,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("id", &dto.id)?;
    dict.set_item("identity_id", &dto.identity_id)?;
    dict.set_item(
        "project",
        match dto.project.as_deref() {
            Some(s) => s.into_pyobject(py)?.into_any().unbind(),
            None => py.None(),
        },
    )?;
    dict.set_item("role", &dto.role)?;
    dict.set_item("created_at", dto.created_at)?;
    Ok(dict.unbind())
}

#[pymodule]
fn cryptal_rust(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Client>()?;
    Ok(())
}
