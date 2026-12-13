use crate::*;

pub(crate) const PKG_MANIFEST_FILES: &[&str] = &[
    "package.json",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lockb",
    "bun.lock",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "requirements.txt",
    "uv.lock",
    "uv.toml",
    "Cargo.toml",
    "Cargo.lock",
    "go.mod",
    "go.sum",
    "go.work",
    ".npmrc",
    ".pnpmfile.cjs",
    ".yarnrc",
    ".yarnrc.yml",
    "bunfig.toml",
    ".cargo/config.toml",
    ".cargo/config",
    "pip.conf",
    ".pip/pip.conf",
];

pub(crate) const PKG_CONFIG_FILES: &[&str] = &[
    ".npmrc",
    ".pnpmfile.cjs",
    ".yarnrc",
    ".yarnrc.yml",
    "bunfig.toml",
    "uv.toml",
    "go.work",
    ".cargo/config.toml",
    ".cargo/config",
    "pip.conf",
    ".pip/pip.conf",
];

pub(crate) struct PkgInstallPlan {
    pub(crate) manager: String,
    pub(crate) packages: Vec<String>,
    pub(crate) cwd_rel: String,
    pub(crate) target_dir: PathBuf,
    pub(crate) shadow_root: PathBuf,
    pub(crate) host_root: PathBuf,
    pub(crate) agent_home_dir: PathBuf,
    pub(crate) org_shared_ro_dir: PathBuf,
    pub(crate) org_agent_pub_dir: PathBuf,
    pub(crate) dev: bool,
    pub(crate) allow_scripts: bool,
    pub(crate) offline: bool,
    pub(crate) timeout_ms: u64,
    pub(crate) registry_domains: Vec<String>,
    pub(crate) pre_manifest_hashes: std::collections::BTreeMap<String, String>,
    pub(crate) evidence_hash: String,
}

pub(crate) struct ProxyAbortGuard(Option<tokio::task::JoinHandle<()>>);

impl Drop for ProxyAbortGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

pub(crate) fn is_safe_package_spec(spec: &str) -> bool {
    if spec.is_empty() || spec.len() > 160 || spec.trim() != spec {
        return false;
    }
    let Some(first) = spec.chars().next() else {
        return false;
    };
    if !(first.is_ascii_alphanumeric() || first == '@') {
        return false;
    }
    if spec.contains("..")
        || spec.contains("://")
        || spec.contains("git+")
        || spec.contains("file:")
        || spec.contains("ssh:")
        || spec.contains(':')
    {
        return false;
    }
    if spec.contains('/') {
        if let Some(after_at) = spec.strip_prefix('@') {
            let mut parts = after_at.split('/');
            let scope = parts.next().unwrap_or("");
            let pkg = parts.next().unwrap_or("");
            if scope.is_empty() || pkg.is_empty() || parts.next().is_some() {
                return false;
            }
        } else {
            // Reject bare `owner/repo` npm GitHub shorthand; only domain-qualified Go module
            // paths (whose first segment contains `.`) may contain `/` without a leading `@`.
            let first_seg = spec
                .split('@')
                .next()
                .unwrap_or(spec)
                .split('/')
                .next()
                .unwrap_or("");
            if first_seg.is_empty() || !first_seg.contains('.') {
                return false;
            }
        }
    }
    spec.chars().all(|c| {
        c.is_ascii()
            && !c.is_control()
            && !c.is_whitespace()
            && !matches!(
                c,
                ';' | '|' | '&' | '$' | '`' | '(' | ')' | '{' | '}' | '<' | '>' | '\\' | '\'' | '"' | '?' | '#'
            )
    })
}

fn hash_single_pkg_file(
    dir: &Path,
    rel_name: &str,
    key_prefix: &str,
    hashes: &mut std::collections::BTreeMap<String, String>,
) -> anyhow::Result<()> {
    // Reject symlink parent directories like `.cargo` or `.pip`.
    if let Some((parent_seg, _)) = rel_name.split_once('/') {
        let parent_dir = dir.join(parent_seg);
        if let Ok(meta) = std::fs::symlink_metadata(&parent_dir) {
            if meta.file_type().is_symlink() {
                bail!(
                    "Refusing package operation: config parent '{}' is a symlink",
                    parent_dir.display()
                );
            }
        }
    }
    let key = format!("{key_prefix}{rel_name}");
    let p = dir.join(rel_name);
    match std::fs::symlink_metadata(&p) {
        Ok(meta) if meta.file_type().is_symlink() => {
            bail!(
                "Refusing package operation: manifest/config '{}' is a symlink",
                p.display()
            );
        }
        Ok(meta) if meta.is_file() => {
            let bytes = std::fs::read(&p)?;
            hashes.insert(key, format!("sha256:{}", hex::encode(Sha256::digest(&bytes))));
        }
        Ok(_) => {
            hashes.insert(key, "NON_FILE".to_string());
        }
        Err(_) => {
            hashes.insert(key, "ABSENT".to_string());
        }
    }
    Ok(())
}

fn hash_yarnrc_variants(
    dir: &Path,
    key_prefix: &str,
    hashes: &mut std::collections::BTreeMap<String, String>,
) -> anyhow::Result<()> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    let mut names: Vec<String> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .filter(|name| name.starts_with(".yarnrc"))
        .collect();
    names.sort();
    for name in names {
        hash_single_pkg_file(dir, &name, key_prefix, hashes)?;
    }
    Ok(())
}

pub(crate) fn hash_pkg_manifests_in_scope(
    target_dir: &Path,
    shadow_root: Option<&Path>,
) -> anyhow::Result<std::collections::BTreeMap<String, String>> {
    let mut hashes = std::collections::BTreeMap::new();
    for name in PKG_MANIFEST_FILES {
        hash_single_pkg_file(target_dir, name, "", &mut hashes)?;
    }
    hash_yarnrc_variants(target_dir, "", &mut hashes)?;

    if let Some(root) = shadow_root {
        let mut cur = target_dir.parent();
        let mut depth = 1usize;
        while let Some(dir) = cur {
            if !dir.starts_with(root) {
                break;
            }
            let prefix = format!("ancestor[{depth}]:");
            for name in PKG_CONFIG_FILES {
                hash_single_pkg_file(dir, name, &prefix, &mut hashes)?;
            }
            hash_yarnrc_variants(dir, &prefix, &mut hashes)?;
            if dir == root {
                break;
            }
            cur = dir.parent();
            depth += 1;
        }
    }
    Ok(hashes)
}

fn resolve_clean_system_python3(shadow_root: &Path, agent_home_dir: &Path) -> anyhow::Result<PathBuf> {
    let is_safe_sys_py = |p: &Path| -> bool {
        if !p.is_absolute()
            || p.starts_with(shadow_root)
            || p.starts_with(agent_home_dir)
        {
            return false;
        }
        let s = p.to_string_lossy();
        if s.contains("/.venv/") || s.contains("/.aegis-bin/") || s.contains("/node_modules/") {
            return false;
        }
        std::fs::metadata(p).is_ok_and(|m| m.is_file())
    };
    for fixed in [
        "/usr/bin/python3",
        "/opt/homebrew/bin/python3",
        "/usr/local/bin/python3",
        "/bin/python3",
    ] {
        let p = Path::new(fixed);
        if is_safe_sys_py(p) {
            return Ok(p.to_path_buf());
        }
    }
    if let Some(path_var) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_var) {
            let cand = dir.join("python3");
            if is_safe_sys_py(&cand) {
                return Ok(cand);
            }
        }
    }
    bail!("No clean system python3 binary found outside shadow workspace")
}

pub(crate) async fn execute_pkg_install(
    identity: &AgentIdentity,
    plan: PkgInstallPlan,
) -> anyhow::Result<Value> {
    let current_hashes = hash_pkg_manifests_in_scope(&plan.target_dir, Some(&plan.shadow_root))?;
    if current_hashes != plan.pre_manifest_hashes {
        bail!(
            "TOCTOU integrity error: package manifest/lockfile state in '{}' changed after approval",
            plan.cwd_rel
        );
    }

    let cache_root = plan.agent_home_dir.join("deps/cache");
    tokio::fs::create_dir_all(&cache_root).await?;

    let mut env = HashMap::new();
    let (cmd, cmd_args): (String, Vec<String>) = match plan.manager.as_str() {
        "npm" | "pnpm" | "yarn" | "bun" => {
            CoWWorkspace::isolate_shadow_dependency_dir(
                &plan.host_root,
                &plan.shadow_root,
                &plan.target_dir,
                "node_modules",
            )?;
            if plan.target_dir != plan.shadow_root {
                CoWWorkspace::isolate_shadow_dependency_dir(
                    &plan.host_root,
                    &plan.shadow_root,
                    &plan.shadow_root,
                    "node_modules",
                )?;
            }
            let mgr_cache = cache_root.join(&plan.manager);
            let pnpm_store = cache_root.join("pnpm-store");
            let pnpm_home = cache_root.join("pnpm-home");
            let xdg_cache = cache_root.join("xdg-cache");
            let xdg_data = cache_root.join("xdg-data");
            let xdg_state = cache_root.join("xdg-state");
            let yarn_cache = cache_root.join("yarn");
            let bun_cache = cache_root.join("bun");
            for dir in [
                &mgr_cache,
                &pnpm_store,
                &pnpm_home,
                &xdg_cache,
                &xdg_data,
                &xdg_state,
                &yarn_cache,
                &bun_cache,
            ] {
                tokio::fs::create_dir_all(dir).await?;
            }
            let cache_str = mgr_cache.display().to_string();
            let pnpm_store_str = pnpm_store.display().to_string();
            env.insert("NPM_CONFIG_USERCONFIG".to_string(), "/dev/null".to_string());
            env.insert("NPM_CONFIG_CACHE".to_string(), cache_str.clone());
            env.insert("npm_config_cache".to_string(), cache_str);
            env.insert("PNPM_STORE_DIR".to_string(), pnpm_store_str.clone());
            env.insert("npm_config_store_dir".to_string(), pnpm_store_str);
            env.insert("PNPM_HOME".to_string(), pnpm_home.display().to_string());
            env.insert("XDG_CACHE_HOME".to_string(), xdg_cache.display().to_string());
            env.insert("XDG_DATA_HOME".to_string(), xdg_data.display().to_string());
            env.insert("XDG_STATE_HOME".to_string(), xdg_state.display().to_string());
            env.insert("YARN_CACHE_FOLDER".to_string(), yarn_cache.display().to_string());
            env.insert("BUN_INSTALL_CACHE_DIR".to_string(), bun_cache.display().to_string());
            env.insert(
                "npm_config_registry".to_string(),
                "https://registry.npmjs.org/".to_string(),
            );
            env.insert("COREPACK_ENABLE_STRICT".to_string(), "0".to_string());
            env.insert("CI".to_string(), "true".to_string());
            if !plan.allow_scripts {
                env.insert("YARN_ENABLE_SCRIPTS".to_string(), "false".to_string());
            }

            let mut mgr_args: Vec<String> = match plan.manager.as_str() {
                "npm" => {
                    let mut a = vec![
                        "install".to_string(),
                        "--no-audit".to_string(),
                        "--no-fund".to_string(),
                    ];
                    if plan.dev && !plan.packages.is_empty() {
                        a.push("--save-dev".to_string());
                    }
                    a
                }
                _ => {
                    if plan.packages.is_empty() {
                        vec!["install".to_string()]
                    } else {
                        let mut a = vec!["add".to_string()];
                        if plan.dev {
                            a.push("-D".to_string());
                        }
                        a
                    }
                }
            };
            if !plan.allow_scripts {
                mgr_args.push("--ignore-scripts".to_string());
            }
            if plan.offline {
                mgr_args.push("--offline".to_string());
            }
            mgr_args.extend(plan.packages.iter().cloned());

            let mut sh_args = vec![
                "-c".to_string(),
                r#"cmd="$1"; shift; exec "$cmd" "$@""#.to_string(),
                "aegis-pkg".to_string(),
                plan.manager.clone(),
            ];
            sh_args.extend(mgr_args);
            ("sh".to_string(), sh_args)
        }
        "pip" | "uv" => {
            CoWWorkspace::isolate_shadow_dependency_dir(
                &plan.host_root,
                &plan.shadow_root,
                &plan.target_dir,
                ".venv",
            )?;
            let mgr_cache = cache_root.join(&plan.manager);
            tokio::fs::create_dir_all(&mgr_cache).await?;
            let deps_dir = plan.agent_home_dir.join("deps");
            if let Ok(meta) = std::fs::symlink_metadata(&deps_dir) {
                if meta.file_type().is_symlink() {
                    bail!("Refusing symlinked gateway deps directory '{}'", deps_dir.display());
                }
            }
            let managed_venv = deps_dir.join("venv");
            if let Ok(meta) = std::fs::symlink_metadata(&managed_venv) {
                if meta.file_type().is_symlink() {
                    bail!(
                        "Refusing symlinked gateway venv directory '{}'",
                        managed_venv.display()
                    );
                }
            }
            let sys_py = resolve_clean_system_python3(&plan.shadow_root, &plan.agent_home_dir)?;
            let cache_str = mgr_cache.display().to_string();
            let managed_venv_str = managed_venv.display().to_string();
            env.insert("AEGIS_SYS_PY".to_string(), sys_py.display().to_string());
            env.insert("AEGIS_MANAGED_VENV".to_string(), managed_venv_str.clone());
            env.insert("VIRTUAL_ENV".to_string(), managed_venv_str.clone());
            env.insert("UV_PROJECT_ENVIRONMENT".to_string(), managed_venv_str.clone());
            env.insert("PIP_CONFIG_FILE".to_string(), "/dev/null".to_string());
            env.insert("PIP_CACHE_DIR".to_string(), cache_str.clone());
            env.insert("UV_CACHE_DIR".to_string(), cache_str);
            env.insert("UV_NO_CONFIG".to_string(), "1".to_string());
            env.insert(
                "PIP_INDEX_URL".to_string(),
                "https://pypi.org/simple".to_string(),
            );
            env.insert(
                "UV_INDEX_URL".to_string(),
                "https://pypi.org/simple".to_string(),
            );

            let managed_venv_py = format!("{managed_venv_str}/bin/python");
            let mut py_args = Vec::new();
            let script = if plan.manager == "pip" {
                if plan.offline {
                    py_args.push("--no-index".to_string());
                }
                if !plan.allow_scripts {
                    py_args.push("--only-binary=:all:".to_string());
                }
                if plan.packages.is_empty() {
                    if plan.target_dir.join("requirements.txt").is_file() {
                        py_args.extend(["-r".to_string(), "requirements.txt".to_string()]);
                    } else {
                        py_args.push(".".to_string());
                    }
                } else {
                    py_args.extend(plan.packages.iter().cloned());
                }
                "if [ ! -x \"$AEGIS_MANAGED_VENV/bin/python\" ]; then \"$AEGIS_SYS_PY\" -m venv \"$AEGIS_MANAGED_VENV\"; fi; if \"$AEGIS_SYS_PY\" -m pip install --help 2>/dev/null | grep -q -- '--python'; then exec \"$AEGIS_SYS_PY\" -m pip install --python \"$AEGIS_MANAGED_VENV/bin/python\" \"$@\"; fi; exec \"$AEGIS_MANAGED_VENV/bin/python\" -m pip install \"$@\""
            } else {
                if plan.offline {
                    py_args.push("--offline".to_string());
                }
                if !plan.allow_scripts {
                    py_args.push("--no-build".to_string());
                }
                if plan.packages.is_empty() {
                    if plan.target_dir.join("requirements.txt").is_file() {
                        py_args.extend([
                            "--python".to_string(),
                            managed_venv_py,
                            "-r".to_string(),
                            "requirements.txt".to_string(),
                        ]);
                        "if [ ! -x \"$AEGIS_MANAGED_VENV/bin/python\" ]; then uv venv \"$AEGIS_MANAGED_VENV\"; fi; exec uv pip install \"$@\""
                    } else {
                        "if [ ! -x \"$AEGIS_MANAGED_VENV/bin/python\" ]; then uv venv \"$AEGIS_MANAGED_VENV\"; fi; exec uv sync \"$@\""
                    }
                } else {
                    py_args.extend(["--python".to_string(), managed_venv_py]);
                    py_args.extend(plan.packages.iter().cloned());
                    "if [ ! -x \"$AEGIS_MANAGED_VENV/bin/python\" ]; then uv venv \"$AEGIS_MANAGED_VENV\"; fi; exec uv pip install \"$@\""
                }
            };
            let mut sh_args = vec!["-c".to_string(), script.to_string(), "aegis-pkg".to_string()];
            sh_args.extend(py_args);
            ("sh".to_string(), sh_args)
        }
        "cargo" => {
            let cargo_home = plan.agent_home_dir.join("deps/cargo_home");
            tokio::fs::create_dir_all(cargo_home.join("registry")).await?;
            tokio::fs::create_dir_all(cargo_home.join("git")).await?;
            env.insert("CARGO_HOME".to_string(), cargo_home.display().to_string());
            env.insert("CARGO_NET_GIT_FETCH_WITH_CLI".to_string(), "false".to_string());

            let mut sh_args = Vec::new();
            let script = if plan.packages.is_empty() {
                if plan.offline {
                    sh_args.push("--offline".to_string());
                }
                r#"exec cargo fetch "$@""#
            } else {
                if plan.dev {
                    sh_args.push("--dev".to_string());
                }
                if plan.offline {
                    sh_args.push("--offline".to_string());
                }
                sh_args.extend(plan.packages.iter().cloned());
                if plan.offline {
                    r#"cargo add "$@" && cargo fetch --offline"#
                } else {
                    r#"cargo add "$@" && cargo fetch"#
                }
            };
            let mut full_args = vec!["-c".to_string(), script.to_string(), "aegis-pkg".to_string()];
            full_args.extend(sh_args);
            ("sh".to_string(), full_args)
        }
        "go" => {
            let go_path = plan.agent_home_dir.join("deps/go_path");
            let go_mod_cache = go_path.join("pkg/mod");
            let go_cache = cache_root.join("go-build");
            tokio::fs::create_dir_all(&go_mod_cache).await?;
            tokio::fs::create_dir_all(&go_cache).await?;
            env.insert("GOPATH".to_string(), go_path.display().to_string());
            env.insert("GOMODCACHE".to_string(), go_mod_cache.display().to_string());
            env.insert("GOCACHE".to_string(), go_cache.display().to_string());
            env.insert("GOTOOLCHAIN".to_string(), "local".to_string());
            env.insert(
                "GOPROXY".to_string(),
                if plan.offline {
                    "off".to_string()
                } else {
                    "https://proxy.golang.org,direct".to_string()
                },
            );
            env.insert(
                "GOSUMDB".to_string(),
                if plan.offline {
                    "off".to_string()
                } else {
                    "sum.golang.org".to_string()
                },
            );

            let mut go_args = Vec::new();
            if plan.packages.is_empty() {
                go_args.push("mod".to_string());
                go_args.push("download".to_string());
            } else {
                go_args.push("get".to_string());
                go_args.extend(plan.packages.iter().cloned());
            }
            let mut sh_args = vec![
                "-c".to_string(),
                r#"cmd="$1"; shift; exec "$cmd" "$@""#.to_string(),
                "aegis-pkg".to_string(),
                "go".to_string(),
            ];
            sh_args.extend(go_args);
            ("sh".to_string(), sh_args)
        }
        other => bail!("Unsupported package manager '{}'", other),
    };

    let (_proxy_guard, egress_proxy_addr, reg_git_cfg, raw_proxy_addr) = if !plan.offline {
        let egress = Arc::new(AegisEgressGateway::new());
        egress
            .allow_domains(&identity.org_id, plan.registry_domains.clone())
            .await;
        let mut reg_cfg = aos_egress::RegistryProxyConfig {
            mode: aos_egress::RegistryMode::OpenRo,
            cache_dir: plan
                .agent_home_dir
                .parent()
                .and_then(|p| p.parent())
                .map(|r| r.join("cache").join("reg")),
            lockfiles: aos_egress::LockfileAllowlist::from_workspace_root(&plan.host_root),
            ..Default::default()
        };
        let _ = reg_cfg.merge_project_file(&plan.host_root);
        let extra_git_hosts: Vec<String> = reg_cfg.extra_git_hosts.iter().cloned().collect();
        egress
            .set_registry_engine(Some(Arc::new(aos_egress::RegistryProxyEngine::new(
                reg_cfg,
            ))))
            .await;
        let (addr, handle) = egress
            .start_local_proxy_abortable("127.0.0.1:0", Some(identity.clone()))
            .await?;
        let raw_addr = addr.to_string();
        let git_cfg = aos_egress::stage_readonly_registry_configs(
            &plan.agent_home_dir,
            &raw_addr,
            &extra_git_hosts,
        )
        .ok();
        (
            Some(ProxyAbortGuard(Some(handle))),
            Some(format!("http://{}", raw_addr)),
            git_cfg,
            Some(raw_addr),
        )
    } else {
        (None, None, None, None)
    };
    if let Some(ref raw_addr) = raw_proxy_addr {
        for (k, v) in aos_egress::build_registry_proxy_envs(
            raw_addr,
            aos_egress::RegistryMode::OpenRo,
            plan.allow_scripts,
            reg_git_cfg.as_deref(),
        ) {
            env.insert(k, v);
        }
        env.insert(
            "UV_INDEX_URL".to_string(),
            format!("http://{raw_addr}/__aegis/reg/pypi/simple/"),
        );
    }

    let sbx = NativeOsSandboxDriver
        .create_sandbox(SandboxConfig {
            identity: identity.clone(),
            tier: IsolationTier::NativeOsSandbox,
            limits: ResourceLimits::default(),
            workspace_dir: plan.shadow_root.clone(),
            agent_home_dir: plan.agent_home_dir.clone(),
            org_shared_ro_dir: plan.org_shared_ro_dir.clone(),
            org_agent_pub_dir: plan.org_agent_pub_dir.clone(),
            egress_proxy_addr,
            host_source_dir: Some(plan.host_root.clone()),
            tighten_home_read: true,
            allowed_loopback_ports: Vec::new(),
            isolate_loopback_only: true,
        })
        .await?;

    let out = sbx
        .exec(ExecSpec {
            command: cmd,
            args: cmd_args,
            cwd: Some(plan.target_dir.clone()),
            env,
            timeout_ms: Some(plan.timeout_ms),
            background: false,
        })
        .await?;

    let post_hashes =
        hash_pkg_manifests_in_scope(&plan.target_dir, Some(&plan.shadow_root)).unwrap_or_default();
    let changed_manifests: Vec<String> = post_hashes
        .iter()
        .filter_map(|(k, v)| {
            if plan.pre_manifest_hashes.get(k) != Some(v) {
                Some(k.clone())
            } else {
                None
            }
        })
        .collect();
    let (stdout_redacted, _) = redact_dlp_secrets(&out.stdout);
    let (stderr_redacted, _) = redact_dlp_secrets(&out.stderr);
    let succeeded = out.exit_code == Some(0);
    let pip_binary_hint = pip_only_binary_failure_hint(&plan.manager, plan.allow_scripts, succeeded);
    let final_stderr = match pip_binary_hint {
        Some(hint) => {
            if stderr_redacted.trim().is_empty() {
                format!("[aegis_hint]: {hint}")
            } else {
                format!("{}\n[aegis_hint]: {hint}", stderr_redacted.trim_end())
            }
        }
        None => stderr_redacted,
    };

    let mut resp = json!({
        "status": if succeeded { "pkg_installed" } else { "pkg_install_failed" },
        "manager": plan.manager,
        "cwd": plan.cwd_rel,
        "packages": plan.packages,
        "exit_code": out.exit_code,
        "duration_ms": out.duration_ms,
        "sandbox_profile_used": out.sandbox_profile_used,
        "registry_domains": if plan.offline { Vec::<String>::new() } else { plan.registry_domains },
        "allow_scripts": plan.allow_scripts,
        "offline": plan.offline,
        "changed_manifests": changed_manifests,
        "host_modified": false,
        "stdout": stdout_redacted,
        "stderr": final_stderr,
        "evidence_hash": plan.evidence_hash,
    });
    if let (Some(hint), Some(obj)) = (pip_binary_hint, resp.as_object_mut()) {
        obj.insert("hint".to_string(), json!(hint));
    }
    Ok(resp)
}

pub(crate) fn pip_only_binary_failure_hint(
    manager: &str,
    allow_scripts: bool,
    succeeded: bool,
) -> Option<&'static str> {
    (!succeeded && manager == "pip" && !allow_scripts).then_some(
        "pip ran with `--only-binary=:all:` because `allow_scripts` is false. If the package is source-only (no prebuilt wheel), retry with `allow_scripts: true` after human approval.",
    )
}

#[cfg(test)]
mod tests {
    use super::pip_only_binary_failure_hint;

    #[test]
    fn pip_only_binary_hint_triggers_only_for_failed_no_scripts_pip() {
        let hint = pip_only_binary_failure_hint("pip", false, false)
            .expect("expected hint for failed pip without allow_scripts");
        assert!(hint.contains("--only-binary=:all:"));
        assert!(hint.contains("allow_scripts: true"));
        assert!(pip_only_binary_failure_hint("pip", true, false).is_none());
        assert!(pip_only_binary_failure_hint("pip", false, true).is_none());
        assert!(pip_only_binary_failure_hint("npm", false, false).is_none());
    }

    #[test]
    fn p1_10_manifest_tracking_and_package_spec_shorthand() {
        for required in [
            "setup.py",
            "setup.cfg",
            ".pnpmfile.cjs",
            "bunfig.toml",
            "uv.toml",
            "go.work",
        ] {
            assert!(
                super::PKG_MANIFEST_FILES.contains(&required),
                "missing manifest {required}"
            );
        }

        // Reject bare owner/repo npm GitHub shorthand and colons.
        for bad in ["owner/repo", "a/b", "github:owner/repo", "@scope/", "@/pkg", "@a/b/c"] {
            assert!(
                !super::is_safe_package_spec(bad),
                "expected rejection for '{bad}'"
            );
        }
        // Allow scoped npm packages and normal specs + qualified Go module paths.
        for good in [
            "lodash",
            "lodash@4.17.21",
            "@scope/pkg",
            "@scope/pkg@1.2.3",
            "github.com/pkg/errors@v0.9.1",
        ] {
            assert!(
                super::is_safe_package_spec(good),
                "expected acceptance for '{good}'"
            );
        }
    }
}
