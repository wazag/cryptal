use super::Storage;
use crate::Result;
use crate::domain::FolderImport;
use crate::error::CoreError;
use crate::path::FolderPath;
use rusqlite::{Connection, params};
use ulid::Ulid;

// ── Options structs ────────────────────────────────────────────────────────────

/// Options for [`Storage::create_folder_import`].
#[derive(Debug, Clone)]
pub struct CreateFolderImportOptions<'a> {
    /// Folder path in the destination environment that receives the import.
    pub parent_path: &'a FolderPath,
    /// Slug of the source environment (must be in the same project).
    pub source_env: &'a str,
    /// Folder path in the source environment to import from.
    pub source_path: &'a FolderPath,
    /// Whether the import is recursive (includes sub-folders).
    pub recursive: bool,
    /// Explicit sort position; `None` appends after the current maximum.
    pub position: Option<i64>,
    /// Identity id of the actor performing the action (for audit).
    pub actor_id: Option<&'a str>,
}

/// Options for [`Storage::update_folder_import`].
#[derive(Debug, Clone)]
pub struct UpdateFolderImportOptions<'a> {
    /// New source environment slug; `None` leaves it unchanged.
    pub new_source_env: Option<&'a str>,
    /// New source folder path; `None` leaves it unchanged.
    pub new_source_path: Option<&'a FolderPath>,
    /// New recursive flag; `None` leaves it unchanged.
    pub new_recursive: Option<bool>,
    /// New sort position; `None` leaves it unchanged.
    pub new_position: Option<i64>,
    /// Identity id of the actor performing the action (for audit).
    pub actor_id: Option<&'a str>,
}

// ── impl Storage ───────────────────────────────────────────────────────────────

impl Storage {
    pub fn create_folder_import(
        &self,
        project_slug: &str,
        env_slug: &str,
        opts: CreateFolderImportOptions<'_>,
    ) -> Result<FolderImport> {
        let CreateFolderImportOptions {
            parent_path,
            source_env,
            source_path,
            recursive,
            position,
            actor_id,
        } = opts;
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, parent_path)?;

        // Resolve source env in the SAME project (cross-project guard).
        let (source_env_id, source_env_slug_owned) =
            self.lookup_env_in_project(&project_id, source_env)?;

        // Resolve source folder under the source env.
        let source_folder_id = self.resolve_folder_id_for(&source_env_id, source_path)?;

        // Self-loop precheck: same folder as parent? Reject.
        if source_folder_id == folder_id {
            return Err(CoreError::Invalid(
                "import target equals parent folder".into(),
            ));
        }

        let id = Ulid::new().to_string();
        let recursive_int = if recursive { 1 } else { 0 };
        let source_path_string = source_path.as_str().to_string();
        let source_env_str = source_env.to_string();

        let final_position = self.with_tx(|c| {
            let pos = if let Some(p) = position {
                p
            } else {
                let max: Option<i64> = c
                    .query_row(
                        "SELECT MAX(position) FROM folder_import WHERE folder_id = ?1",
                        params![folder_id],
                        |r| r.get(0),
                    )
                    .ok();
                max.map(|m| m + 1).unwrap_or(0)
            };
            c.execute(
                "INSERT INTO folder_import
                   (id, folder_id, source_env_id, source_path, source_recursive, position)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    id,
                    folder_id,
                    source_env_id,
                    source_path_string,
                    recursive_int,
                    pos,
                ],
            )?;
            let resource_path = format!(
                "projects/{project_slug}/environments/{env_slug}/folders{}/imports/{id}",
                parent_path.as_str()
            );
            self.record_event(
                c,
                actor_id,
                "import:create",
                Some(&project_id),
                Some(&env_id),
                &resource_path,
                serde_json::json!({
                    "source_env": source_env_str,
                    "source_path": source_path_string,
                    "recursive": recursive,
                }),
            )?;
            Ok(pos)
        })?;

        Ok(FolderImport {
            id,
            folder_id,
            source_env_id,
            source_env_slug: source_env_slug_owned,
            source_path: source_path_string,
            source_recursive: recursive,
            position: final_position,
        })
    }

    pub fn list_folder_imports(
        &self,
        project_slug: &str,
        env_slug: &str,
        parent_path: &FolderPath,
    ) -> Result<Vec<FolderImport>> {
        let (_, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        let folder_id = self.resolve_folder_id_for(&env_id, parent_path)?;
        self.with_conn(|c| {
            let mut stmt = c.prepare(
                "SELECT fi.id, fi.folder_id, fi.source_env_id, e.slug, fi.source_path,
                        fi.source_recursive, fi.position
                   FROM folder_import fi
                   JOIN environment e ON e.id = fi.source_env_id
                  WHERE fi.folder_id = ?1
                  ORDER BY fi.position ASC",
            )?;
            let rows = stmt
                .query_map(params![folder_id], |r| {
                    Ok(FolderImport {
                        id: r.get(0)?,
                        folder_id: r.get(1)?,
                        source_env_id: r.get(2)?,
                        source_env_slug: r.get(3)?,
                        source_path: r.get(4)?,
                        source_recursive: r.get::<_, i64>(5)? != 0,
                        position: r.get(6)?,
                    })
                })?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            Ok(rows)
        })
    }

    pub fn update_folder_import(
        &self,
        project_slug: &str,
        env_slug: &str,
        import_id: &str,
        opts: UpdateFolderImportOptions<'_>,
    ) -> Result<FolderImport> {
        let UpdateFolderImportOptions {
            new_source_env,
            new_source_path,
            new_recursive,
            new_position,
            actor_id,
        } = opts;
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;

        // Read existing row to know what to keep.
        let existing = self.with_conn(|c| {
            c.query_row(
                "SELECT folder_id, source_env_id, source_path FROM folder_import WHERE id = ?1",
                params![import_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                },
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("folder_import:{import_id}"))
                }
                other => CoreError::Storage(other),
            })
        })?;
        let (folder_id, current_source_env_id, current_source_path) = existing;

        // Verify the import lives in the requested (project, env). If folder_id's env != env_id, 404.
        self.with_conn(|c| {
            let env_for_folder: String = c.query_row(
                "SELECT environment_id FROM folder WHERE id = ?1",
                params![folder_id],
                |r| r.get(0),
            )?;
            if env_for_folder != env_id {
                return Err(CoreError::NotFound(format!("folder_import:{import_id}")));
            }
            Ok(())
        })?;

        // Resolve new source env / path if provided.
        let (new_source_env_id, _new_source_env_slug) = if let Some(slug) = new_source_env {
            let (eid, eslug) = self.lookup_env_in_project(&project_id, slug)?;
            (eid, eslug)
        } else {
            let slug: String = self.with_conn(|c| {
                Ok(c.query_row(
                    "SELECT slug FROM environment WHERE id = ?1",
                    params![current_source_env_id],
                    |r| r.get(0),
                )?)
            })?;
            (current_source_env_id.clone(), slug)
        };

        let new_source_path_string = match new_source_path {
            Some(p) => {
                // Verify the new source folder resolves.
                self.resolve_folder_id_for(&new_source_env_id, p)?;
                p.as_str().to_string()
            }
            None => current_source_path,
        };

        let new_recursive_int = new_recursive.map(|b| if b { 1 } else { 0 });

        let mut changed_fields: Vec<&str> = Vec::new();
        if new_source_env.is_some() {
            changed_fields.push("source_env");
        }
        if new_source_path.is_some() {
            changed_fields.push("source_path");
        }
        if new_recursive.is_some() {
            changed_fields.push("recursive");
        }
        if new_position.is_some() {
            changed_fields.push("position");
        }

        self.with_tx(|c| {
            let rows_changed = c.execute(
                "UPDATE folder_import
                    SET source_env_id    = ?1,
                        source_path      = ?2,
                        source_recursive = COALESCE(?3, source_recursive),
                        position         = COALESCE(?4, position)
                  WHERE id = ?5",
                params![
                    new_source_env_id,
                    new_source_path_string,
                    new_recursive_int,
                    new_position,
                    import_id,
                ],
            )?;
            if rows_changed == 0 {
                return Err(CoreError::NotFound(format!("folder_import:{import_id}")));
            }
            let resource_path =
                format!("projects/{project_slug}/environments/{env_slug}/imports/{import_id}");
            self.record_event(
                c,
                actor_id,
                "import:update",
                Some(&project_id),
                Some(&env_id),
                &resource_path,
                serde_json::json!({ "changed": changed_fields }),
            )?;
            Ok(())
        })?;

        // Re-read for canonical row + freshly joined env slug.
        let result = self.with_conn(|c| {
            c.query_row(
                "SELECT fi.id, fi.folder_id, fi.source_env_id, e.slug, fi.source_path,
                        fi.source_recursive, fi.position
                   FROM folder_import fi
                   JOIN environment e ON e.id = fi.source_env_id
                  WHERE fi.id = ?1",
                params![import_id],
                |r| {
                    Ok(FolderImport {
                        id: r.get(0)?,
                        folder_id: r.get(1)?,
                        source_env_id: r.get(2)?,
                        source_env_slug: r.get(3)?,
                        source_path: r.get(4)?,
                        source_recursive: r.get::<_, i64>(5)? != 0,
                        position: r.get(6)?,
                    })
                },
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("folder_import:{import_id}"))
                }
                other => CoreError::Storage(other),
            })
        })?;
        Ok(result)
    }

    pub fn delete_folder_import(
        &self,
        project_slug: &str,
        env_slug: &str,
        import_id: &str,
        actor_id: Option<&str>,
    ) -> Result<()> {
        let (project_id, env_id) = self.lookup_env_id(project_slug, env_slug)?;
        self.with_tx(|c| {
            // Verify ownership: import's folder must belong to the requested env.
            let folder_env: Option<String> = c
                .query_row(
                    "SELECT f.environment_id
                       FROM folder_import fi
                       JOIN folder f ON f.id = fi.folder_id
                      WHERE fi.id = ?1",
                    params![import_id],
                    |r| r.get(0),
                )
                .ok();
            match folder_env {
                Some(fe) if fe == env_id => {}
                _ => {
                    return Err(CoreError::NotFound(format!("folder_import:{import_id}")));
                }
            }
            let rows_changed = c.execute(
                "DELETE FROM folder_import WHERE id = ?1",
                params![import_id],
            )?;
            if rows_changed == 0 {
                return Err(CoreError::NotFound(format!("folder_import:{import_id}")));
            }
            let resource_path =
                format!("projects/{project_slug}/environments/{env_slug}/imports/{import_id}");
            self.record_event(
                c,
                actor_id,
                "import:delete",
                Some(&project_id),
                Some(&env_id),
                &resource_path,
                serde_json::json!({}),
            )?;
            Ok(())
        })
    }

    /// Resolve an env slug within a specific project. Used for cross-project guard.
    pub(crate) fn lookup_env_in_project(
        &self,
        project_id: &str,
        env_slug: &str,
    ) -> Result<(String, String)> {
        self.with_conn(|c| {
            c.query_row(
                "SELECT id, slug FROM environment
                   WHERE project_id = ?1 AND slug = ?2",
                params![project_id, env_slug],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
            )
            .map_err(|e| match e {
                rusqlite::Error::QueryReturnedNoRows => {
                    CoreError::NotFound(format!("environment:{env_slug}"))
                }
                other => CoreError::Storage(other),
            })
        })
    }
}

/// Resolver helper for T5: returns imports for a folder in DESCENDING position order.
#[allow(dead_code)]
pub(crate) fn list_imports_for_folder(
    conn: &Connection,
    folder_id: &str,
) -> Result<Vec<FolderImport>> {
    let mut stmt = conn.prepare(
        "SELECT fi.id, fi.folder_id, fi.source_env_id, e.slug, fi.source_path,
                fi.source_recursive, fi.position
           FROM folder_import fi
           JOIN environment e ON e.id = fi.source_env_id
          WHERE fi.folder_id = ?1
          ORDER BY fi.position DESC",
    )?;
    let rows = stmt
        .query_map(params![folder_id], |r| {
            Ok(FolderImport {
                id: r.get(0)?,
                folder_id: r.get(1)?,
                source_env_id: r.get(2)?,
                source_env_slug: r.get(3)?,
                source_path: r.get(4)?,
                source_recursive: r.get::<_, i64>(5)? != 0,
                position: r.get(6)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}
