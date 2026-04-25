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

#[pyclass]
struct Client {
    inner: Arc<RustClient>,
    runtime: Arc<tokio::runtime::Runtime>,
}

#[pymethods]
impl Client {
    #[new]
    fn new(socket_path: String) -> PyResult<Self> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .build()
            .map_err(|e| PyRuntimeError::new_err(format!("tokio runtime: {e}")))?;
        Ok(Self {
            inner: Arc::new(RustClient::unix(PathBuf::from(socket_path))),
            runtime: Arc::new(rt),
        })
    }

    fn create_project(&self, py: Python<'_>, slug: &str, name: &str) -> PyResult<Py<PyDict>> {
        let c = self.inner.clone();
        let slug = slug.to_string();
        let name = name.to_string();
        let dto = py
            .allow_threads(|| {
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
            .allow_threads(|| {
                self.runtime
                    .block_on(async move { c.get_project(&slug).await })
            })
            .map_err(map_err)?;
        dto_to_dict(py, &dto)
    }

    fn list_projects(&self, py: Python<'_>) -> PyResult<Vec<Py<PyDict>>> {
        let c = self.inner.clone();
        let resp = py
            .allow_threads(|| {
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
            .allow_threads(|| {
                self.runtime
                    .block_on(async move { c.update_project(&slug, new_name.as_deref()).await })
            })
            .map_err(map_err)?;
        dto_to_dict(py, &dto)
    }

    fn delete_project(&self, py: Python<'_>, slug: &str) -> PyResult<()> {
        let c = self.inner.clone();
        let slug = slug.to_string();
        py.allow_threads(|| {
            self.runtime
                .block_on(async move { c.delete_project(&slug).await })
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

#[pymodule]
fn cryptal_rust(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Client>()?;
    Ok(())
}
